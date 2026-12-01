/*
 * Copyright © 2025 Valve Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

use anyhow::{bail, Result};
use argon2::Argon2;
use pbkdf2::pbkdf2_hmac;
use serde::{Serialize, Deserialize};
use std::num::NonZeroU32;

/// A key derivation function
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Kdf {
    Pbkdf2(Pbkdf2),
    Argon2id(Argon2id),
}

impl Default for Kdf {
    /// Get the default KDF
    fn default() -> Self {
        Self::Pbkdf2(Pbkdf2::default())
    }
}

impl std::str::FromStr for Kdf {
    type Err = anyhow::Error;
    /// Create a KDF from a string (like "pbkdf2,iter=100000")
    fn from_str(s: &str) -> Result<Self> {
        let (ptype, params) = s.split_once(',').unwrap_or((s, ""));
        let kdf = match ptype {
            "pbkdf2" => Kdf::Pbkdf2(str::parse(params)?),
            "argon2id" => Kdf::Argon2id(str::parse(params)?),
            _ => bail!("invalid KDF type: '{ptype}'"),
        };
        Ok(kdf)
    }
}

impl Kdf {
    /// Derive a password using a salt
    pub fn derive(&self, pass: &[u8], salt: &[u8], result: &mut [u8]) -> Result<()> {
        match self {
            Kdf::Pbkdf2(f) => f.derive(pass, salt, result),
            Kdf::Argon2id(f) => f.derive(pass, salt, result),
        }
    }

    /// Create the fastest possible KDF. Useful where security is not important
    pub const fn fastest() -> Self {
        Kdf::Pbkdf2(Pbkdf2::fastest())
    }
}


/// The PBKDF2 key derivation function.
///
/// This uses HMAC-SHA512 as its pseudorandom function.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Pbkdf2 {
    iterations: NonZeroU32,
}

impl Default for Pbkdf2 {
    /// Create a PBKDF2 with the default parameters
    fn default() -> Self {
        const ITER : NonZeroU32 = NonZeroU32::new(1000000).unwrap();
        if cfg!(test) {
            Self::fastest()
        } else {
            Self::new(ITER)
        }
    }
}

impl std::str::FromStr for Pbkdf2 {
    type Err = anyhow::Error;
    /// Create a Pbkdf2 from a string of options ("iter=N")
    fn from_str(s: &str) -> Result<Self> {
        let mut kdf = Pbkdf2::default();
        for p in s.split(',') {
            if let Some((key, value)) = p.split_once('=') {
                match key {
                    "iter" => kdf.iterations = str::parse(value)?,
                    _ => bail!("unknown PBKDF2 param: '{key}'"),
                }
            } else if !p.is_empty() {
                bail!("invalid PBKDF2 param: '{p}'");
            }
        }
        Ok(kdf)
    }
}

impl Pbkdf2 {
    pub const fn new(iterations: NonZeroU32) -> Self {
        Self { iterations }
    }

    /// Create the fastest possible KDF. Useful where security is not important
    pub const fn fastest() -> Self {
        const ITER : NonZeroU32 = NonZeroU32::new(1).unwrap();
        Pbkdf2::new(ITER)
    }

    /// Derive a password using a salt
    pub fn derive(&self, pass: &[u8], salt: &[u8], result: &mut [u8]) -> Result<()> {
        pbkdf2_hmac::<sha2::Sha512>(pass, salt, self.iterations.get(), result);
        Ok(())
    }
}


/// The Argon2id key derivation function.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(try_from = "Argon2idParams")]
pub struct Argon2id {
    iterations: NonZeroU32,
    /// Memory cost in KiB
    memcost: NonZeroU32,
    lanes: NonZeroU32,
}

/// Unvalidated parameters, used only for deserialization
#[derive(Deserialize)]
struct Argon2idParams {
    iterations: NonZeroU32,
    memcost: NonZeroU32,
    lanes: NonZeroU32,
}

impl TryFrom<Argon2idParams> for Argon2id {
    type Error = anyhow::Error;
    /// Convert [`Argon2idParams`] into [`Argon2id`], validating the parameters
    fn try_from(p: Argon2idParams) -> Result<Self, Self::Error> {
        Argon2id::new(p.iterations, p.memcost, p.lanes)
    }
}

impl std::str::FromStr for Argon2id {
    type Err = anyhow::Error;
    /// Create an Argon2id from a string of options ("iter=X,memcost=Y,lanes=Z")
    fn from_str(s: &str) -> Result<Self> {
        let (mut iter, mut memcost, mut lanes) = (None, None, None);
        for p in s.split(',') {
            if let Some((key, value)) = p.split_once('=') {
                match key {
                    "iter" => iter = Some(str::parse(value)?),
                    "memcost" => memcost = Some(str::parse(value)?),
                    "lanes" => lanes = Some(str::parse(value)?),
                    _ => bail!("unknown argon2id param: '{key}'"),
                }
            } else if !p.is_empty() {
                bail!("invalid argon2id param: '{p}'");
            }
        }
        let (Some(iter), Some(memcost), Some(lanes)) = (iter, memcost, lanes) else {
            bail!("argon2id requires iter, memcost and lanes");
        };
        Argon2id::new(iter, memcost, lanes)
    }
}

impl Argon2id {
    fn new(iterations: NonZeroU32, memcost: NonZeroU32, lanes: NonZeroU32) -> Result<Self> {
        _ = argon2::Params::new(memcost.get(), iterations.get(), lanes.get(), None)?;
        Ok(Self { iterations, memcost, lanes })
    }

    /// Derive a password using a salt
    pub fn derive(&self, pass: &[u8], salt: &[u8], result: &mut [u8]) -> Result<()> {
        let params = argon2::Params::new(self.memcost.get(), self.iterations.get(), self.lanes.get(), None)?;
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        argon.hash_password_into(pass, salt, result)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use base64::prelude::*;
    use std::num::NonZeroU32;
    use super::{Argon2id, Kdf, Pbkdf2};

    const KDF_DATA: &[[&str; 5]] = &[
        [
            "1234", // password
            "vdntwBKZ5ahXJly/1wNhyZzYKS13byCW22Lt/YQgMQE=", // salt
            "pbkdf2,iter=65535", // KDF
            "32", // output length
            "RMHUPAZRCII9HBuA3LvxcUWrdChXqS5J46tOBmNJQkM=", // expected result
        ],
        [
            "3rogOH9HcseUlJP0n2NcYpA7KIcxEtPq", // password
            "zDF2am9A9I3TxPCRuNeTwnbmMtfK9Tgq53Gl8e0fDek=", // salt
            "pbkdf2,iter=1000000", // KDF
            "64", // output length
            "ZMmGN7V7qj+qtzgZYCtUnaTnX3ICAqAP6rIJvWaEceNVilaWKQ3PofHtie8tRrYOtwVpWxaIbD2SZkyL9QXwlQ==", // expected result
        ],
        [
            "aPQ8jMpc", // password
            "Ig35AsUoPr8=", // salt
            "pbkdf2,iter=50", // KDF
            "16", // output length
            "ZdPyXwhKywPAihNOjJtQqg==", // expected result
        ],
        [
            "Nxu4ZrmJI9ITD6Ww", // password
            "dyqGwOhJI1XtaTB1/JJUwC20uxyGeOoNP6ghP3CqYaY=", // salt
            "argon2id,iter=3,memcost=52,lanes=4", // KDF
            "32", // output length
            "Hq8c+50LmOGbm32+0J7Gc7l6Jyu9YX/KdJuR9qYEsFs=", // expected result
        ],
        [
            "7IkBMDYwQxdmbpnj", // password
            "veKElMF+JXiCWwndv86L0w==", // salt
            "argon2id,memcost=40,lanes=2,iter=6", // KDF
            "64", // output length
            "gTAN2LDitacf4rk+C/rT25/GdU0+gcvWKujGUF88KiZbltGXX9jsJxMdUbu1onDFuKLUncqwh/wP9nSKDJunlQ==", // expected result
        ],
        [
            "b0LMBrMq", // password
            "xnO/47AWjoU=", // salt
            "argon2id,iter=64,lanes=2,memcost=32", // KDF
            "16", // output length
            "YN0YRZIeuAg12LitUOjRog==", // expected result
        ],
    ];

    #[test]
    fn test_kdf() -> Result<()> {
        for item in KDF_DATA {
            let pass = item[0].as_bytes();
            let salt = BASE64_STANDARD.decode(item[1]).unwrap();
            let kdf = str::parse::<Kdf>(item[2]).unwrap();
            let len = str::parse(item[3]).unwrap();
            let expected = BASE64_STANDARD.decode(item[4]).unwrap();

            let mut result = vec![0u8; len];
            kdf.derive(pass, &salt, &mut result)?;
            assert_eq!(result, expected, "KDF output doesn't match the expected value");
        }

        Ok(())
    }

    #[test]
    fn test_kdf_from_str() -> Result<()> {
        let pbkdf2 = |n| Kdf::Pbkdf2(Pbkdf2::new(NonZeroU32::new(n).unwrap()));
        let argon2id = |i, m, l| Kdf::Argon2id(Argon2id::new(
            NonZeroU32::new(i).unwrap(),
            NonZeroU32::new(m).unwrap(),
            NonZeroU32::new(l).unwrap()).unwrap());
        let valid = [
            ("pbkdf2", Kdf::Pbkdf2(Pbkdf2::default())),
            ("pbkdf2,", Kdf::Pbkdf2(Pbkdf2::default())),
            ("pbkdf2,iter=5", pbkdf2(5)),
            ("pbkdf2,iter=12,", pbkdf2(12)),
            ("argon2id,iter=12,memcost=65536,lanes=8", argon2id(12,65536,8)),
            ("argon2id,iter=16,memcost=32,lanes=4,", argon2id(16,32,4)),
        ];
        for (s, expected) in valid {
            assert!(str::parse::<Kdf>(s)? == expected, "Unexpected result when parsing KDF '{s}'");
        }

        let invalid = [
            "PBKDF2", "pbkdf2,iter", "pbkdf2,iter=", " pbkdf2,iter=8", "pbkdf2,iter=50 ",
            "pbkdf2,iter=0", "pbkdf2,iter=-1", "pbkdf2,iter=abc", "pbkdf2,foo=1", "", "foo",
            "argon2id", "argon2id,iter=16", "argon2id,memcost=65536", "argon2id,lanes=4",
            "argon2id,iter=16,memcost=65536", "argon2id,iter=16,lanes=4",
            "argon2id,memcost=65536,lanes=4", "argon2id,iter=16,memcost=31,lanes=4",
            "argon2id,iter=0,memcost=65536,lanes=4", "argon2id,iter=-1,memcost=65536,lanes=4",
            "argon2id,iter=16,memcost=0,lanes=4", "argon2id,iter=16,memcost=-1,lanes=4",
            "argon2id,iter=16,memcost=65536,lanes=0", "argon2id,iter=16,memcost=65536,lanes=-1",
            "argon2id,iter,memcost=65536,lanes=4", "argon2id,iter=16,memcost=65536,lanes=4,foo=1",
        ];
        for s in invalid {
            assert!(str::parse::<Kdf>(s).is_err(), "Unexpected success when parsing KDF '{s}'");
        }

        Ok(())
    }
}
