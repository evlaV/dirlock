/*
 * Copyright © 2025-2026 Valve Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

mod pamlib;

use pamsm::{LogLvl, Pam, PamError, PamFlags, PamLibExt, PamMsgStyle, PamServiceModule, pam_module};
use dirlock::{
    DirStatus,
    EncryptedDir,
    Host,
    Keystore,
    convert::{conversion_status, ConversionStatus},
    protector::ProtectorKey,
    recovery::RecoveryKey,
    util,
};
use std::ffi::c_int;

type Result<T> = std::result::Result<T, PamError>;

const PAM_UPDATE_AUTHTOK : c_int = 0x2000;
const PAM_PRELIM_CHECK   : c_int = 0x4000;

// Use with:
// auth [success=done user_unknown=ignore default=die] pam_dirlock.so
// password [success=done user_unknown=ignore default=die] pam_dirlock.so
// We cannot use 'default=ignore' because we don't want the unix
// module to try to authenticate this

/// Authentication data to store in the PAM context.
/// This contains the protector key that can be used to unlock the
/// user's home directory or change a protector password.
#[derive(Clone)]
struct AuthData(Option<ProtectorKey>);

impl AuthData {
    /// Name used by pam_open_session()
    const SESSION: &str = "dirlock_session_key";
    /// Name used by pam_chauthtok()
    const CHAUTHTOK: &str = "dirlock_chauthtok_key";

    /// Store a [`ProtectorKey`] in the PAM handle so it can later be retrieved
    fn store(pamh: &Pam, name: &str, protkey: ProtectorKey) -> Result<()> {
        let data = AuthData(Some(protkey));
        unsafe { pamh.send_data(name, data)? };
        Ok(())
    }

    /// Retrieve a [`ProtectorKey`] from the PAM handle, removing it from there
    fn take(pamh: &Pam, name: &str) -> Option<ProtectorKey> {
        let data : Result<Self> = unsafe { pamh.retrieve_data(name) };
        let key = data.ok().and_then(|d| d.0);
        if key.is_some() {
            // Remove the old data from the PAM module
            unsafe { let _ = pamh.send_data(name, AuthData(None)); }
        }
        key
    }
}

impl pamsm::PamData for AuthData {
    fn cleanup(&self, _pam: Pam, _flags: PamFlags, _status: PamError) {
    }
}


fn log_warning(pamh: &Pam, msg: impl AsRef<str>) {
    let _ = pamh.syslog(LogLvl::WARNING, msg.as_ref());
}

fn log_notice(pamh: &Pam, msg: impl AsRef<str>) {
    let _ = pamh.syslog(LogLvl::NOTICE, msg.as_ref());
}

fn log_info(pamh: &Pam, msg: impl AsRef<str>) {
    let _ = pamh.syslog(LogLvl::INFO, msg.as_ref());
}

fn pam_init(pamh: &Pam) -> bool {
    if let Err(e) = dirlock::init() {
        log_warning(pamh, format!("{e}"));
        false
    } else {
        true
    }
}

/// Get the user name and check that it's an ASCII string
fn get_user(pamh: &Pam) -> Result<&str> {
    match pamh.get_user(None)?.ok_or(PamError::AUTH_ERR)?.to_str() {
        Ok(s) if s.is_ascii() => Ok(s),
        _ => Err(PamError::AUTH_ERR),
    }
}

/// Get information about the user's home directory.
///
/// If it's not encrypted by dirlock then return PAM_USER_UNKNOWN so
/// other PAM modules can try to handle it.
fn get_home_data(pamh: &Pam, user: &str, ks: &Keystore) -> Result<EncryptedDir> {
    match dirlock::open_home(user, ks) {
        Ok(Some(DirStatus::Encrypted(d))) => Ok(d),
        Ok(Some(_)) => Err(PamError::USER_UNKNOWN), // The home directory is not encrypted with dirlock
        Ok(None)    => Err(PamError::USER_UNKNOWN), // The home directory does not exist
        Err(e)      => {
            // SERVICE_ERR kills the whole PAM stack, so say why.
            log_warning(pamh, format!("error opening the home dir; user={user} error={e}"));
            Err(PamError::SERVICE_ERR)
        },
    }
}

/// Get the value of PAM_RHOST and return whether it is local or remote.
fn get_rhost(pamh: &Pam) -> Host {
    let rhost = pamh.get_rhost().unwrap_or(None).map(|h| h.to_bytes());
    match rhost.unwrap_or(b"") {
        b"" | b"localhost" | b"127.0.0.1" | b"::1" => Host::Local,
        _ => Host::Remote,
    }
}

/// Show an error message to the user
fn show_pam_error(pamh: &Pam, text: &str) {
    match pamh.get_service() {
        // ssh won't display the error messages until the user is
        // logged in, so it's better not to show anything
        Ok(Some(s)) if s == c"sshd" => (),
        _ => _ = pamh.conv(Some(text), PamMsgStyle::ERROR_MSG),
    }
}

/// Try the modhex-encoded recovery key `pass` on `dir`.
///
/// If `pass` is unset, the user will be prompted for one.
///
/// Returns `true` on success (storing the key in the PAM session),
/// `false` if the directory cannot be unlocked with `pass`, or an
/// error if PAM returns one.
fn try_recovery_key(pamh: &Pam, dir: &EncryptedDir, pass: Option<&[u8]>) -> Result<bool> {
    let Some(recovery) = &dir.recovery else {
        return Ok(false);
    };
    let pass = match pass {
        Some(p) => p,
        None => pamh.conv(Some("Enter recovery key: "), PamMsgStyle::PROMPT_ECHO_OFF)?
            .map(|p| p.to_bytes())
            .ok_or(PamError::AUTH_ERR)?
    };
    if let Ok(key) = RecoveryKey::from_ascii_bytes(pass) {
        if recovery.unwrap_key(key.protector_key()).is_some() {
            AuthData::store(pamh, AuthData::SESSION, key.into_protector_key())?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Implementation of pam_sm_authenticate().
///
/// Used for authentication when 'autologin' is enabled. In this case
/// we don't ask for a password. We succeed or fail depending on
/// whether the home directory is already unlocked.
fn do_authenticate_autologin(pamh: Pam) -> Result<()> {
    let ks = Keystore::default();
    let user = get_user(&pamh)?;

    match get_home_data(&pamh, user, &ks) {
        Ok(d) => {
            if d.key_status == dirlock::KeyStatus::Present {
                log_info(&pamh, format!("autologin; home already unlocked for user {user}"));
                Ok(())
            } else {
                log_warning(&pamh, format!("autologin; home is locked for user {user}"));
                Err(PamError::AUTH_ERR)
            }
        }
        Err(PamError::USER_UNKNOWN) => {
            // If there's an ongoing conversion, disable autologin to
            // give it a chance to finish while the user is logged out.
            if let Ok(Some(dir)) = util::get_homedir(user) {
                match conversion_status(&dir) {
                    Ok(ConversionStatus::Ongoing(_) | ConversionStatus::Deferred(_)) => {
                        log_warning(&pamh, format!("autologin; home is being converted for user {user}"));
                        Err(PamError::AUTH_ERR)
                    }
                    Ok(_) => Err(PamError::USER_UNKNOWN),
                    Err(e) => {
                        // Be conservative here: log the error but return USER_UNKNOWN
                        log_warning(&pamh, format!(
                            "autologin; error checking for an existing conversion for {user}'s home dir: {e}")
                        );
                        Err(PamError::USER_UNKNOWN)
                    }
                }
            } else {
                Err(PamError::USER_UNKNOWN)
            }
        }
        Err(e) => Err(e),
    }
}

/// Implementation of pam_sm_authenticate().
///
/// Used for authentication when 'autologin' is disabled.
fn do_authenticate(pamh: Pam) -> Result<()> {
    let ks = Keystore::default();
    let user = get_user(&pamh)?;
    let homedir = get_home_data(&pamh, user, &ks)?;
    let rhost = get_rhost(&pamh);

    let mut available_protectors = false;

    for p in &homedir.protectors.usable {
        if ! p.protector.is_available() {
            continue;
        }

        let protid = &p.protector.id;
        let prompt = match p.protector.get_prompt(rhost) {
            Ok(p) => p,
            Err(e) => {
                log_warning(&pamh, format!("unable to use protector {protid}; user={user} error={e}"));
                show_pam_error(&pamh, &e);
                continue;
            },
        };

        available_protectors = true;

        // Get the password
        let pass = if p.protector.needs_password() {
            pamh.conv(Some(&format!("{prompt}: ")), PamMsgStyle::PROMPT_ECHO_OFF)?
                .map(|p| p.to_bytes())
                .ok_or(PamError::AUTH_ERR)?
        } else {
            _ = pamh.conv(Some(&prompt), PamMsgStyle::TEXT_INFO);
            b""
        };

        // An empty password means that the user wants to skip this protector
        if p.protector.needs_password() && pass.is_empty() {
            log_info(&pamh, format!("protector skipped; user={user} protector={protid}"));
            continue;
        }

        // If the user entered something that resembles a recovery key, try it first
        if try_recovery_key(&pamh, &homedir, Some(pass))? {
            return Ok(());
        }

        // Check if the password can unlock the home directory (but don't actually unlock it)
        match p.protector.unwrap_key(pass) {
            Ok(Some(protkey)) => {
                return AuthData::store(&pamh, AuthData::SESSION, protkey);
            },
            Ok(None) => log_notice(&pamh, format!("authentication failure; user={user} protector={protid}")),
            Err(e) => log_warning(&pamh, format!("authentication failure; user={user} protector={protid} error={e}")),
        }

        show_pam_error(&pamh, "Authentication failed");
    }

    if !available_protectors {
        // If there were no available protectors maybe we can still use a recovery key
        if homedir.recovery.is_some() {
            if try_recovery_key(&pamh, &homedir, None)? {
                return Ok(());
            }
            show_pam_error(&pamh, "Authentication failed");
        } else {
            show_pam_error(&pamh, "Cannot authenticate: no available protectors");
        }
    }

    Err(PamError::AUTH_ERR)
}


/// Implementation of pam_sm_chauthtok
///
/// Used for changing passwords (with 'passwd' or similar)
fn do_chauthtok(pamh: Pam, flags: PamFlags) -> Result<()> {
    let ks = Keystore::default();
    let user = get_user(&pamh)?;
    let mut homedir = get_home_data(&pamh, user, &ks)?;

    // At the preliminary check step we look for a protector
    // that can be unlocked with the current password.
    // If we find it, we store the protector key so we
    // don't have to unlock it again later.
    if flags.bits() & PAM_PRELIM_CHECK != 0 {
        let rhost = get_rhost(&pamh);

        // Get only the protectors that are available and can be updated
        let prots : Vec<_> = homedir.protectors.usable.iter_mut().filter(|p| {
            p.protector.can_change_password() && p.protector.is_available() &&
                p.protector.get_prompt(rhost).is_ok()
        }).collect();

        if prots.is_empty() {
            let _ = pamh.conv(Some("No available protectors."), PamMsgStyle::ERROR_MSG);
            log_notice(&pamh, format!("cannot change password; no available protectors; user={user}"));
            return Err(PamError::AUTH_ERR);
        }

        // Get the current password
        let pass = pamlib::get_oldauthtok(&pamh).map(|p| p.to_bytes())?;

        // No protector has an empty password, don't try them
        if pass.is_empty() {
            log_notice(&pamh, format!("authentication failure; user={user} error=empty password"));
            return Err(PamError::AUTH_ERR);
        }

        for p in prots {
            match p.protector.unwrap_key(pass) {
                Ok(None) => (),
                Ok(Some(protkey)) => return AuthData::store(&pamh, AuthData::CHAUTHTOK, protkey),
                Err(e) => {
                    let protid = &p.protector.id;
                    log_warning(&pamh, format!("authentication failure; user={user} protector={protid} error={e}"));
                },
            }
        }
        log_notice(&pamh, format!("authentication failure; user={user}"));
        return Err(PamError::AUTH_ERR);
    }

    // Retrieve the protector key previously stored at the preliminary check
    let protkey = AuthData::take(&pamh, AuthData::CHAUTHTOK);

    // If we don't receive PAM_UPDATE_AUTHTOK at this point then something is wrong
    if flags.bits() & PAM_UPDATE_AUTHTOK == 0 {
        return Err(PamError::ABORT);
    }

    // Get the old and new passwords
    let pass = pamlib::get_oldauthtok(&pamh).map(|p| p.to_bytes())?;
    let newpass = pamh.get_authtok(None)?
        .map(|p| p.to_bytes())
        .ok_or(PamError::AUTHTOK_ERR)?;

    // Check that the new password is not empty
    if newpass.is_empty() {
        if ! flags.contains(PamFlags::SILENT) {
            let _ = pamh.conv(Some("No password has been supplied."), PamMsgStyle::ERROR_MSG);
        }
        return Err(PamError::AUTHTOK_ERR);
    }

    // Check that the new password is different from the old one
    if newpass == pass {
        if ! flags.contains(PamFlags::SILENT) {
            let _ = pamh.conv(Some("The password has not been changed."), PamMsgStyle::ERROR_MSG);
        }
        return Err(PamError::AUTHTOK_ERR);
    }

    let Some(protkey) = protkey else {
        log_warning(&pamh, format!("error retrieving auth token for user {user}"));
        return Err(PamError::AUTHTOK_ERR);
    };
    let protid = protkey.get_id();
    if let Some(p) = homedir.protectors.usable.iter_mut().find(|p| p.protector.id == protid) {
        // Change the password
        match dirlock::wrap_and_save_protector_key(&mut p.protector, protkey, newpass, &ks) {
            Ok(()) => {
                log_notice(&pamh, format!("password changed for user {user}, protector={protid}"));
                return Ok(());
            },
            Err(e) => {
                log_warning(&pamh, format!("error changing password; user={user} protector={protid} error={e}"));
                return Err(PamError::AUTH_ERR);
            },
        }
    }

    log_warning(&pamh, format!("unable to change the password for user {user}"));
    Err(PamError::AUTH_ERR)
}

fn do_open_session(pamh: Pam) -> Result<()> {
    let ks = Keystore::default();
    let user = get_user(&pamh)?;
    let protkey = AuthData::take(&pamh, AuthData::SESSION);

    // If a conversion is in progress for this user's home, mark it as
    // dirty and let them log in (the directory is still unencrypted
    // so there's no need to unlock it).
    // TODO: if the conversion was interrupted due to e.g. a system crash
    // it must be manually restarted. Maybe notify the user about it?
    match dirlock::mark_home_dirty(user) {
        Ok(true) => {
            log_info(&pamh, format!("session opened during conversion for user {user}"));
            return Ok(());
        }
        Ok(false) => (),  // No conversion in progress; fall through.
        Err(e) => {
            log_warning(&pamh, format!("error checking conversion for user {user}: {e}"));
            return Err(PamError::SERVICE_ERR);
        }
    }

    let homedir = get_home_data(&pamh, user, &ks)?;
    // If the home directory is already unlocked then we are done
    if homedir.key_status == dirlock::KeyStatus::Present {
        log_info(&pamh, format!("session opened for user {user}"));
        return Ok(());
    }
    // Otherwise we need to unlock it using the protector key stored in the session
    let Some(protkey) = protkey else {
        log_warning(&pamh, format!("error retrieving auth token from session for user {user}"));
        return Err(PamError::SESSION_ERR);
    };
    match homedir.unlock_with_protkey(&protkey) {
        Ok(true) => {
            log_info(&pamh, format!("session opened for user {user}; home unlocked"));
            Ok(())
        },
        Ok(false) => {
            log_warning(&pamh, format!("error unlocking home; user={user}, error=invalid protector key!"));
            Err(PamError::SESSION_ERR)
        },
        Err(e) => {
            log_warning(&pamh, format!("error unlocking home; user={user}, error={e}"));
            Err(PamError::SESSION_ERR)
        },
    }
}

fn do_close_session(pamh: Pam) -> Result<()> {
    let ks = Keystore::default();
    let user = get_user(&pamh)?;
    // TODO: this can fail if the keystore cannot be read by the process
    // running PAM. It's harmless but it leaves an ugly message in the journal.
    let _homedir = get_home_data(&pamh, user, &ks)?;
    log_info(&pamh, format!("session closed for user {user}"));
    Ok(())
}

// This is the glue for the pamsm crate
struct FscryptPam;
pam_module!(FscryptPam);

impl PamServiceModule for FscryptPam {
    fn authenticate(pamh: Pam, _flags: PamFlags, args: Vec<String>) -> PamError {
        if ! pam_init(&pamh) {
            return PamError::SERVICE_ERR;
        }
        let autologin = args.iter().any(|a| a == "autologin");
        if autologin {
            do_authenticate_autologin(pamh).err().unwrap_or(PamError::SUCCESS)
        } else {
            do_authenticate(pamh).err().unwrap_or(PamError::SUCCESS)
        }
    }

    fn open_session(pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        if ! pam_init(&pamh) {
            return PamError::SERVICE_ERR;
        }
        match do_open_session(pamh) {
            Ok(()) => PamError::SUCCESS,
            Err(PamError::USER_UNKNOWN) => PamError::SUCCESS,
            Err(_) => PamError::SESSION_ERR,
        }
    }

    fn close_session(pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        if ! pam_init(&pamh) {
            return PamError::SERVICE_ERR;
        }
        match do_close_session(pamh) {
            Ok(()) => PamError::SUCCESS,
            Err(PamError::USER_UNKNOWN) => PamError::SUCCESS,
            Err(_) => PamError::SESSION_ERR,
        }
    }

    fn setcred(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        PamError::SUCCESS
    }

    fn chauthtok(pamh: Pam, flags: PamFlags, _args: Vec<String>) -> PamError {
        if ! pam_init(&pamh) {
            return PamError::SERVICE_ERR;
        }
        do_chauthtok(pamh, flags).err().unwrap_or(PamError::SUCCESS)
    }
}
