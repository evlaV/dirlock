/*
 * Copyright © 2025 Valve Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

use anyhow::{bail, Result};
use pbkdf2::pbkdf2_hmac;
use serde::{Serialize, Deserialize};
use std::num::NonZeroU32;

/// A key derivation function
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Kdf {
    Pbkdf2(Pbkdf2),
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use base64::prelude::*;
    use std::num::NonZeroU32;
    use super::{Kdf, Pbkdf2};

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
        let valid = [
            ("pbkdf2", Kdf::Pbkdf2(Pbkdf2::default())),
            ("pbkdf2,", Kdf::Pbkdf2(Pbkdf2::default())),
            ("pbkdf2,iter=5", pbkdf2(5)),
            ("pbkdf2,iter=12,", pbkdf2(12)),
        ];
        for (s, expected) in valid {
            assert!(str::parse::<Kdf>(s)? == expected, "Unexpected result when parsing KDF '{s}'");
        }

        let invalid = [
            "PBKDF2", "pbkdf2,iter", "pbkdf2,iter=", " pbkdf2,iter=8", "pbkdf2,iter=50 ",
            "pbkdf2,iter=0", "pbkdf2,iter=-1", "pbkdf2,iter=abc", "pbkdf2,foo=1", "", "foo",
        ];
        for s in invalid {
            assert!(str::parse::<Kdf>(s).is_err(), "Unexpected success when parsing KDF '{s}'");
        }

        Ok(())
    }
}
