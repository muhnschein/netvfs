// SPDX-License-Identifier: LGPL-2.1-or-later

use super::*;

const PASSPHRASE: &[u8] = b"correct-horse";
const WRONG: &[u8] = b"wrong-pass";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/keys/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn refusal(r: Result<KeyMaterial, Status>) -> (ErrorName, String) {
    let e = r.unwrap_err();
    (e.name, e.message)
}

fn unsupported(message: &str) -> (ErrorName, String) {
    (ErrorName::Unsupported, message.to_owned())
}

fn auth(message: &str) -> (ErrorName, String) {
    (ErrorName::AuthFailed, message.to_owned())
}

const RSA: &str = "RSA keys are not supported; generate a new key, or use an Ed25519 or ECDSA key";
const DSA: &str = "DSA keys are not supported; generate a new key, or use an Ed25519 or ECDSA key";
const LEGACY: &str = "Keys encrypted in the legacy PEM format are not supported; generate a new key";
const NOT_A_KEY: &str = "The file is not a private key in OpenSSH or PEM format";
const UNUSABLE: &str = "The file is not a key this app can use (Ed25519 or ECDSA in OpenSSH or PEM format)";
const PROTECTED: &str = "The key is protected by a passphrase";
const NOT_CORRECT: &str = "The passphrase is not correct";
const ENCRYPTION: &str =
    "The key's encryption is not supported; re-encrypt it with ssh-keygen -p, or generate a new key";

struct Golden {
    file: String,
    passphrase: Vec<u8>,
    outcome: Result<(String, String, String), (String, String)>,
}

fn golden() -> Vec<Golden> {
    let text = String::from_utf8(fixture("golden.txt")).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split(" | ").collect();
            let passphrase = match f[1] {
                "-" => Vec::new(),
                "right" => PASSPHRASE.to_vec(),
                "wrong" => WRONG.to_vec(),
                other => panic!("{other}"),
            };
            let outcome = match f[2] {
                "ok" => Ok((f[3].to_owned(), f[4].to_owned(), f[5].to_owned())),
                "error" => Err((f[3].to_owned(), f[4].to_owned())),
                other => panic!("{other}"),
            };
            Golden { file: f[0].to_owned(), passphrase, outcome }
        })
        .collect()
}

#[test]
fn ed25519_and_ecdsa_keys_come_out_as_the_libssh_tools_made_them() {
    let (mut accepted, mut refused, mut changed) = (0, 0, 0);
    for g in golden() {
        let got = import(&fixture(&g.file), &g.passphrase);
        let what = format!("{} with {:?}", g.file, String::from_utf8_lossy(&g.passphrase));
        let now_refused = if g.file.starts_with("rsa-") {
            Some(RSA)
        } else if g.file.ends_with("-legacyenc") {
            Some(LEGACY)
        } else {
            None
        };
        match (now_refused, g.outcome) {
            (Some(message), _) => {
                assert_eq!(refusal(got), unsupported(message), "{what}");
                changed += 1;
            }
            (None, Ok((algorithm, line, fingerprint))) => {
                let key = got.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert_eq!(
                    (key.algorithm, key.public_line, key.fingerprint),
                    (algorithm, line, fingerprint),
                    "{what}"
                );
                accepted += 1;
            }
            (None, Err((name, message))) => {
                let message = match g.file.as_str() {
                    "putty.ppk" => PUTTY.to_owned(),
                    file if file.starts_with("dsa-") => DSA.to_owned(),
                    _ => message,
                };
                let (got_name, got_message) = refusal(got);
                assert_eq!((format!("{got_name:?}"), got_message), (name, message), "{what}");
                refused += 1;
            }
        }
    }
    assert_eq!((accepted, refused, changed), (13, 15, 12));
}

#[test]
fn fingerprints_are_the_ones_ssh_keygen_prints() {
    for (file, passphrase, expected) in [
        ("ed25519-openssh", &b""[..], "SHA256:ZGPW31uwJF+/lR0hhEstPwJCRwMYsx0C3T2YPcRL/3c"),
        ("ed25519-openssh-enc", PASSPHRASE, "SHA256:V3dDf1W0ahmN12EbuUrVqKGy5H6JjR9COfxe/qTnMXA"),
        ("ecdsa256-openssh-enc", PASSPHRASE, "SHA256:SNWJ21BVWCzQsk85ZyyesWyjOtDfbrKuDgyWGZL230o"),
        ("ecdsa384-openssh", b"", "SHA256:a/xciQX6h6MjX1LfE2A3wscREIa1TDh2SEIot7+BZ0k"),
        ("ecdsa521-openssh", b"", "SHA256:bBjqHz+u3v9oFDtTvN/rqfQvkJGXZgdKwAib0NUmqZk"),
        ("ecdsa256-pkcs8", b"", "SHA256:pWre/J4xCEqz4Sug+7R22xl6gL093vNj/PmBYnWiE+Q"),
        ("ecdsa256-sec1", b"", "SHA256:zTzly0CmpuUxbn1GTWJLooirxac7YtHpHdR4Su2PLk0"),
    ] {
        assert_eq!(import(&fixture(file), passphrase).unwrap().fingerprint, expected, "{file}");
    }
}

fn stored_scalar_len(file: &str) -> usize {
    fn string(data: &[u8]) -> (&[u8], &[u8]) {
        let (len, rest) = data.split_at(4);
        rest.split_at(usize::try_from(u32::from_be_bytes(len.try_into().unwrap())).unwrap())
    }
    let text = String::from_utf8(fixture(file)).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let blob = BASE64.decode(body.as_bytes()).unwrap();
    let mut rest = blob.strip_prefix(b"openssh-key-v1\0").unwrap();
    for _ in 0..3 {
        rest = string(rest).1;
    }
    rest = rest.split_at(4).1;
    rest = string(rest).1;
    let mut rest = string(rest).0.split_at(8).1;
    for _ in 0..3 {
        rest = string(rest).1;
    }
    string(rest).0.len()
}

#[test]
fn p256_keys_with_a_short_scalar() {
    assert_eq!(stored_scalar_len("ecdsa256-short-scalar"), 31);
    let pub_file = String::from_utf8(fixture("ecdsa256-short-scalar.pub")).unwrap();
    let blob = pub_file.split_whitespace().nth(1).unwrap();
    for (file, passphrase) in [("ecdsa256-short-scalar", &b""[..]), ("ecdsa256-short-scalar-enc", PASSPHRASE)]
    {
        let key = read_private_key(&fixture(file), passphrase).unwrap_or_else(|e| panic!("{file}: {e:?}"));
        let Some(russh::keys::ssh_key::private::EcdsaKeypair::NistP256 { private, .. }) =
            key.key_data().ecdsa()
        else {
            panic!("{file}: not a P-256 key");
        };
        assert_eq!(private.as_slice()[0], 0, "{file}: the scalar is padded to 32 bytes");
        let material = material(&key).unwrap();
        assert_eq!(material.algorithm, "ecdsa-sha2-nistp256");
        assert_eq!(material.public_line, format!("ecdsa-sha2-nistp256 {blob} sailfish-backup"));
        assert_eq!(material.fingerprint, "SHA256:eHNCT7aZVPJ7aBziwLCZ5kCrJrZ99PG/sVG9z//cpwo");
        let signature = key.sign("netvfs", HashAlg::Sha256, b"message").unwrap();
        key.public_key().verify("netvfs", b"message", &signature).unwrap();
        assert!(key.public_key().verify("netvfs", b"massage", &signature).is_err());
        assert_eq!(describe(&material.private_key).unwrap(), material);
    }
    assert_eq!(refusal(import(&fixture("ecdsa256-short-scalar-enc"), WRONG)), auth(NOT_CORRECT));
}

#[test]
fn public_lines_carry_the_blob_of_the_pub_file() {
    for file in ["ed25519-openssh", "ecdsa384-openssh", "ecdsa521-openssh", "ecdsa256-pkcs8", "ecdsa256-sec1"]
    {
        let key = import(&fixture(file), b"").unwrap();
        let pub_file = String::from_utf8(fixture(&format!("{file}.pub"))).unwrap();
        let fields: Vec<&str> = pub_file.split_whitespace().collect();
        assert_eq!(key.public_line, format!("{} {} sailfish-backup", fields[0], fields[1]), "{file}");
        assert_eq!(key.algorithm, fields[0]);
    }
}

#[test]
fn encrypted_keys_need_the_right_passphrase() {
    for file in [
        "ed25519-openssh-enc",
        "ecdsa256-openssh-enc",
        "ed25519-pkcs8-enc",
        "ecdsa256-pkcs8-enc",
        "ecdsa256-pkcs8-scrypt",
    ] {
        let key = import(&fixture(file), PASSPHRASE).unwrap();
        assert_eq!(refusal(import(&fixture(file), b"")), auth(PROTECTED), "{file}");
        assert_eq!(refusal(import(&fixture(file), WRONG)), auth(NOT_CORRECT), "{file}");
        assert_eq!(refusal(describe(&fixture(file))), auth(PROTECTED), "{file}");
        let text = std::str::from_utf8(&key.private_key).unwrap();
        assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"), "{file}");
        let stored = PrivateKey::from_openssh(text).unwrap();
        assert!(!stored.is_encrypted());
        assert!(stored.comment().is_empty());
        assert_eq!(describe(&key.private_key).unwrap(), key);
    }
    assert_eq!(refusal(import(&fixture("ed25519-pkcs8-enc"), b"\xff")), auth(NOT_CORRECT));
    import(&fixture("ed25519-openssh"), WRONG).unwrap();
    import(&fixture("ecdsa256-pkcs8"), WRONG).unwrap();
}

const PUTTY: &str = "PuTTY keys are not supported; export the key in OpenSSH format";
const TOO_COSTLY: &str =
    "Opening this key would take too long; protect it with fewer rounds, or generate a new key";

fn with_bcrypt_rounds(file: &str, rounds: u32) -> Vec<u8> {
    with_openssh_blob(file, |blob| {
        let plus = |a: usize, b: usize| a.checked_add(b).unwrap();
        let kdf = plus(blob.windows(6).position(|w| w == b"bcrypt").unwrap(), 6);
        let salt_len = u32::from_be_bytes(blob[plus(kdf, 4)..plus(kdf, 8)].try_into().unwrap());
        let at = plus(plus(kdf, 8), usize::try_from(salt_len).unwrap());
        let field = at..plus(at, 4);
        assert_eq!(
            u32::from_be_bytes(blob[field.clone()].try_into().unwrap()),
            24,
            "ssh-keygen's default rounds"
        );
        blob[field].copy_from_slice(&rounds.to_be_bytes());
    })
}

fn with_openssh_blob(file: &str, change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let text = String::from_utf8(fixture(file)).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut blob = BASE64.decode(body.as_bytes()).unwrap();
    change(&mut blob);
    let encoded = BASE64.encode(&blob);
    let lines: Vec<&str> = encoded.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("{OPENSSH_BEGIN}\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n")).into_bytes()
}

fn with_scheme(file: &str, change: impl FnOnce(&mut EncryptionScheme)) -> Vec<u8> {
    use pkcs8::der::EncodePem;
    let text = String::from_utf8(fixture(file)).unwrap();
    let (_label, document) = pkcs8::SecretDocument::from_pem(&text).unwrap();
    let mut info = document.decode_msg::<pkcs8::EncryptedPrivateKeyInfoRef<'_>>().unwrap();
    change(&mut info.encryption_algorithm);
    info.to_pem(LineEnding::LF).unwrap().into_bytes()
}

fn with_pbes2(file: &str, change: impl FnOnce(&mut pbes2::Parameters)) -> Vec<u8> {
    with_scheme(file, |scheme| {
        let EncryptionScheme::Pbes2(parameters) = scheme else { panic!("{file} is not PBES2") };
        change(parameters);
    })
}

fn rewrapped(file: &[u8], width: usize, newline: &str) -> Vec<u8> {
    let text = std::str::from_utf8(file).unwrap();
    let (armour, body): (Vec<&str>, Vec<&str>) = text.lines().partition(|l| l.starts_with("-----"));
    let body = body.concat();
    let lines: Vec<&str> = body.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect();
    assert_eq!(armour.len(), 2);
    [armour[0], &lines.join(newline), armour[1], ""].join(newline).into_bytes()
}

#[test]
fn only_refusals_of_keys_too_costly_to_open_carry_the_too_costly_detail() {
    for file in ["ed25519-openssh-rounds1025", "ecdsa256-pkcs8-iter1000001", "ecdsa256-pkcs8-scrypt-p5"] {
        assert_eq!(import(&fixture(file), b"").unwrap_err().detail, "too costly", "{file}");
    }
    for file in ["rsa-openssh", "ecdsa256-pkcs8-des3", "ecdsa256-pem-legacyenc"] {
        assert_eq!(import(&fixture(file), b"").unwrap_err().detail, "", "{file}");
    }
}

#[test]
fn keys_too_costly_to_open_are_refused_before_the_passphrase() {
    for file in ["ed25519-openssh-rounds1025", "ecdsa256-pkcs8-iter1000001", "ecdsa256-pkcs8-scrypt-p5"] {
        for passphrase in [PASSPHRASE, b"", WRONG] {
            assert_eq!(refusal(import(&fixture(file), passphrase)), unsupported(TOO_COSTLY), "{file}");
        }
    }
    let bcrypt = |rounds| refusal(import(&with_bcrypt_rounds("ed25519-openssh-enc", rounds), b""));
    assert_eq!(bcrypt(MAX_BCRYPT_ROUNDS), auth(PROTECTED));
    assert_eq!(bcrypt(MAX_BCRYPT_ROUNDS + 1), unsupported(TOO_COSTLY));
    assert_eq!(bcrypt(1 << 20), unsupported(TOO_COSTLY));
    assert_eq!(bcrypt(u32::MAX), unsupported(UNUSABLE));
    let pbkdf2 = |iterations| {
        let file = with_pbes2("ecdsa256-pkcs8-enc", |p| {
            let pbes2::Kdf::Pbkdf2(kdf) = &mut p.kdf else { panic!("not PBKDF2") };
            kdf.iteration_count = iterations;
        });
        refusal(import(&file, b""))
    };
    assert_eq!(pbkdf2(MAX_PBKDF2_ITERATIONS), auth(PROTECTED));
    assert_eq!(pbkdf2(MAX_PBKDF2_ITERATIONS + 1), unsupported(TOO_COSTLY));
    let scrypt = |n: u64, r: u16, p: u16| {
        let file = with_pbes2("ecdsa256-pkcs8-scrypt", |params| {
            let pbes2::Kdf::Scrypt(kdf) = &mut params.kdf else { panic!("not scrypt") };
            (kdf.cost_parameter, kdf.block_size, kdf.parallelization) = (n, r, p);
        });
        refusal(import(&file, b""))
    };
    assert_eq!(scrypt(1 << 16, 8, 1), auth(PROTECTED));
    assert_eq!(scrypt(1 << 17, 8, 1), unsupported(TOO_COSTLY));
    assert_eq!(scrypt(1 << 14, 32, 1), auth(PROTECTED));
    assert_eq!(scrypt(1 << 14, 33, 1), unsupported(TOO_COSTLY));
    assert_eq!(scrypt(u64::MAX, u16::MAX, 1), unsupported(TOO_COSTLY));
    assert_eq!(scrypt(1 << 14, 8, MAX_SCRYPT_PARALLELISM), auth(PROTECTED));
    assert_eq!(scrypt(1 << 14, 8, MAX_SCRYPT_PARALLELISM + 1), unsupported(TOO_COSTLY));
    for file in ["ed25519-openssh-enc", "ecdsa256-pkcs8-enc", "ecdsa256-pkcs8-scrypt"] {
        assert_eq!(refusal(import(&fixture(file), b"")), auth(PROTECTED), "{file}");
    }
}

#[test]
fn a_costly_pkcs8_key_wrapped_at_76_columns_is_refused_before_the_passphrase() {
    let file = with_pbes2("ecdsa256-pkcs8-enc", |p| {
        let pbes2::Kdf::Pbkdf2(kdf) = &mut p.kdf else { panic!("not PBKDF2") };
        kdf.iteration_count = MAX_PBKDF2_ITERATIONS + 1;
    });
    let text = String::from_utf8(file).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let lines: Vec<&str> = body.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect();
    let wrapped = format!(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
        lines.join("\n")
    );
    let started = std::time::Instant::now();
    let refused = refusal(import(wrapped.as_bytes(), WRONG));
    assert_eq!(refused, unsupported(TOO_COSTLY), "after {:?}", started.elapsed());
}

#[test]
fn encrypted_pkcs8_keys_read_alike_at_any_line_width_and_line_ending() {
    let expected = import(&fixture("ecdsa256-pkcs8-enc"), PASSPHRASE).unwrap();
    let iterations = |n| {
        with_pbes2("ecdsa256-pkcs8-enc", |p| {
            let pbes2::Kdf::Pbkdf2(kdf) = &mut p.kdf else { panic!("not PBKDF2") };
            kdf.iteration_count = n;
        })
    };
    let costly_scrypt = with_pbes2("ecdsa256-pkcs8-scrypt", |p| {
        let pbes2::Kdf::Scrypt(kdf) = &mut p.kdf else { panic!("not scrypt") };
        kdf.cost_parameter = 1 << 17;
    });
    for (width, newline) in [(64, "\n"), (76, "\n"), (64, "\r\n"), (76, "\r\n"), (usize::MAX, "\n")] {
        let layout = |file: &[u8]| rewrapped(file, width, newline);
        let what = format!("{width} columns, {newline:?}");
        let file = layout(&fixture("ecdsa256-pkcs8-enc"));
        assert_eq!(import(&file, PASSPHRASE).unwrap(), expected, "{what}");
        let by_russh = russh::keys::decode_secret_key(
            std::str::from_utf8(&file).unwrap(),
            std::str::from_utf8(PASSPHRASE).ok(),
        );
        assert_eq!(fingerprint(by_russh.unwrap().public_key()), expected.fingerprint, "{what}");
        assert_eq!(
            refusal(import(&layout(&iterations(MAX_PBKDF2_ITERATIONS)), b"")),
            auth(PROTECTED),
            "{what}"
        );
        assert_eq!(
            refusal(import(&layout(&iterations(MAX_PBKDF2_ITERATIONS + 1)), WRONG)),
            unsupported(TOO_COSTLY),
            "{what}"
        );
        assert_eq!(refusal(import(&layout(&costly_scrypt), WRONG)), unsupported(TOO_COSTLY), "{what}");
    }
}

#[test]
fn encrypted_pkcs8_keys_whose_protection_cannot_be_read_are_refused_before_the_passphrase() {
    let armoured = |body: &str| {
        format!("{PKCS8_ENCRYPTED_BEGIN}\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n").into_bytes()
    };
    let text = String::from_utf8(fixture("ecdsa256-pkcs8-enc")).unwrap();
    let (_label, document) = pkcs8::SecretDocument::from_pem(&text).unwrap();
    let pbkdf2_oid = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
    let mut unknown_kdf = document.as_bytes().to_vec();
    let at = unknown_kdf.windows(pbkdf2_oid.len()).position(|w| w == pbkdf2_oid).unwrap();
    unknown_kdf[at.checked_add(pbkdf2_oid.len() - 1).unwrap()] = 0x7f;
    let pbes1 = with_scheme("ecdsa256-pkcs8-enc", |scheme| {
        *scheme = EncryptionScheme::Pbes1(pkcs8::pkcs5::pbes1::Algorithm {
            encryption: pkcs8::pkcs5::pbes1::EncryptionScheme::PbeWithSha1AndDesCbc,
            parameters: pkcs8::pkcs5::pbes1::Parameters { salt: [0; 8], iteration_count: 2048 },
        });
    });
    let mut openssh_inside = format!("{PKCS8_ENCRYPTED_BEGIN}\n").into_bytes();
    openssh_inside.extend(fixture("ed25519-openssh-enc"));
    let pkcs12 =
        pkcs8_encrypted_der(&String::from_utf8(fixture("ecdsa256-pkcs8-pkcs12-3des")).unwrap()).unwrap();
    let pkcs12_then_more = [&pkcs12[..], &[0]].concat();
    let header = 2 + usize::from(pkcs12[1] & 0x7f);
    let algorithm = &pkcs12[header..header + 2 + usize::from(pkcs12[header + 1])];
    let algorithm_alone = [&[0x30, u8::try_from(algorithm.len()).unwrap()][..], algorithm].concat();
    let fields_then_more = [&pkcs12[header..], &[0x02, 0x01, 0x00]].concat();
    let fields_then_more =
        [&[0x30, 0x81, u8::try_from(fields_then_more.len()).unwrap()][..], &fields_then_more].concat();
    for (file, expected) in [
        (armoured(&BASE64.encode(&pkcs12_then_more)), UNUSABLE),
        (armoured(&BASE64.encode(&algorithm_alone)), UNUSABLE),
        (armoured(&BASE64.encode(&fields_then_more)), UNUSABLE),
        (armoured("AAAA"), UNUSABLE),
        (armoured("MIIB!!!!"), UNUSABLE),
        (armoured(""), UNUSABLE),
        (armoured(&BASE64.encode(&unknown_kdf)), ENCRYPTION),
        (pbes1, ENCRYPTION),
        (fixture("ecdsa256-pkcs8-des3"), ENCRYPTION),
        (fixture("ecdsa256-pkcs8-pkcs12-3des"), ENCRYPTION),
        (openssh_inside, UNUSABLE),
    ] {
        for passphrase in [PASSPHRASE, b"", WRONG] {
            assert_eq!(
                refusal(import(&file, passphrase)),
                unsupported(expected),
                "{}",
                String::from_utf8_lossy(&file)
            );
        }
    }
}

#[test]
fn keys_whose_encryption_cannot_be_opened_name_the_fix_instead_of_a_wrong_passphrase() {
    let file = fixture("ecdsa256-pkcs8-sha1prf");
    assert_eq!(refusal(import(&file, PASSPHRASE)), unsupported(ENCRYPTION));
    assert_eq!(refusal(import(&file, WRONG)), unsupported(ENCRYPTION));
    assert_eq!(refusal(import(&file, b"")), auth(PROTECTED));
}

#[test]
fn refused_keys_name_the_fix() {
    for (file, passphrase, expected) in [
        ("rsa-openssh", &b""[..], unsupported(RSA)),
        ("rsa-openssh-enc", b"", unsupported(RSA)),
        ("rsa-openssh-enc", PASSPHRASE, unsupported(RSA)),
        ("rsa-pem-pkcs1", b"", unsupported(RSA)),
        ("rsa-pkcs8", b"", unsupported(RSA)),
        ("rsa-pem-legacyenc", PASSPHRASE, unsupported(RSA)),
        ("dsa-openssh", b"", unsupported(DSA)),
        ("dsa-pem-openssl", b"", unsupported(DSA)),
        ("dsa-pem-traditional", b"", unsupported(DSA)),
        (
            "ed448-pkcs8-openssl",
            b"",
            unsupported(
                "Key type 1.3.101.113 is not supported; generate a new key, or use an Ed25519 or ECDSA key",
            ),
        ),
        ("ecdsa256-pem-legacyenc", b"", unsupported(LEGACY)),
        ("ecdsa256-pem-legacyenc", PASSPHRASE, unsupported(LEGACY)),
        ("putty.ppk", b"", unsupported(PUTTY)),
        (
            "ed25519-cert-cert.pub",
            b"",
            unsupported("SSH certificates are not supported; choose a private key file"),
        ),
        ("ed25519-openssh.pub", b"", unsupported("This is a public key; choose the private key file")),
        ("rsa-openssh.pub", b"", unsupported("This is a public key; choose the private key file")),
    ] {
        assert_eq!(refusal(import(&fixture(file), passphrase)), expected, "{file}");
    }
}

#[test]
fn wrong_files_are_told_apart_by_their_detail() {
    let detail = |file: &[u8]| {
        let e = import(file, b"").unwrap_err();
        (e.name, e.detail)
    };
    let named = |detail: &str| (ErrorName::Unsupported, detail.to_owned());
    let public_forms: [&[u8]; 4] = [
        &fixture("ed25519-openssh.pub"),
        &fixture("ed25519-cert-cert.pub"),
        b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n",
        b"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"me\"\nAAAAC3NzaC1lZDI1NTE5\n---- END SSH2 PUBLIC KEY ----\n",
    ];
    for file in public_forms {
        assert_eq!(detail(file), named(PUBLIC_KEY_DETAIL), "{}", String::from_utf8_lossy(file));
    }
    assert_eq!(detail(&fixture("putty.ppk")), named(PUTTY_KEY_DETAIL));
    assert_eq!(detail(b"hello"), named(NOT_A_KEY_DETAIL));
    assert_eq!(detail(&fixture("rsa-openssh")), named(""));
}

#[test]
fn files_that_are_no_keys() {
    let cases: [(&[u8], (ErrorName, String)); 9] = [
        (b"", unsupported(NOT_A_KEY)),
        (b"not a key", unsupported(NOT_A_KEY)),
        (b"\xff\xfe", unsupported(NOT_A_KEY)),
        (b"ssh-ed25519 notbase64 comment", unsupported(NOT_A_KEY)),
        (b"ssh-ed25519", unsupported(NOT_A_KEY)),
        (b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", unsupported(NOT_A_KEY)),
        (
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
            unsupported(UNUSABLE),
        ),
        (b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", unsupported(UNUSABLE)),
        (b"-----BEGIN EC PRIVATE KEY-----\n!!!!\n-----END EC PRIVATE KEY-----\n", unsupported(UNUSABLE)),
    ];
    for (text, expected) in cases {
        assert_eq!(refusal(import(text, b"")), expected, "{}", String::from_utf8_lossy(text));
    }
    let mut padded = b"\n\n  ".to_vec();
    padded.extend(fixture("ed25519-openssh"));
    import(&padded, b"").unwrap();
    let mut large = fixture("ed25519-openssh");
    large.resize(MAX_KEY_FILE + 1, b'\n');
    assert_eq!(refusal(import(&large, b"")), unsupported(NOT_A_KEY));
    large.truncate(MAX_KEY_FILE);
    import(&large, b"").unwrap();
}

#[test]
fn ecdsa_keys_whose_curve_is_not_their_points_are_unusable() {
    let p256 = with_openssh_blob("ecdsa384-openssh", |blob| {
        let (from, to) = (b"\0\0\0\x08nistp384", b"\0\0\0\x08nistp256");
        assert_eq!(blob.windows(from.len()).filter(|w| *w == from).count(), 2);
        while let Some(at) = blob.windows(from.len()).position(|w| w == from) {
            blob[at..at.checked_add(from.len()).unwrap()].copy_from_slice(to);
        }
    });
    assert_eq!(refusal(import(&p256, b"")), unsupported(UNUSABLE));
}

#[test]
fn the_algorithms() {
    check_algorithm(&Algorithm::Ed25519).unwrap();
    for curve in [EcdsaCurve::NistP256, EcdsaCurve::NistP384, EcdsaCurve::NistP521] {
        check_algorithm(&Algorithm::Ecdsa { curve }).unwrap();
    }
    for hash in [None, Some(HashAlg::Sha256), Some(HashAlg::Sha512)] {
        assert_eq!(check_algorithm(&Algorithm::Rsa { hash }).unwrap_err().message, RSA);
    }
    assert_eq!(check_algorithm(&Algorithm::Dsa).unwrap_err().message, DSA);
    for sk in [Algorithm::SkEd25519, Algorithm::SkEcdsaSha2NistP256] {
        assert_eq!(check_algorithm(&sk).unwrap_err().message, "Security-key (FIDO) keys are not supported");
    }
    let other = Algorithm::new("x-unknown@example.org").unwrap();
    assert_eq!(
        check_algorithm(&other).unwrap_err().message,
        "Key type x-unknown@example.org is not supported; generate a new key, or use an Ed25519 or ECDSA key"
    );
}

#[test]
fn generated_keys() {
    let first = generate().unwrap();
    let second = generate().unwrap();
    assert_ne!(first.public_line, second.public_line);
    assert_ne!(first.private_key, second.private_key);
    assert_eq!(first.algorithm, "ssh-ed25519");
    let fields: Vec<&str> = first.public_line.split(' ').collect();
    assert_eq!((fields.len(), fields[0], fields[2]), (3, "ssh-ed25519", "sailfish-backup"));
    assert!(fields[1].starts_with("AAAAC3NzaC1lZDI1NTE5"), "{}", fields[1]);
    assert!(first.fingerprint.starts_with("SHA256:"));
    assert_eq!(first.fingerprint.len(), 50);
    assert_eq!(describe(&first.private_key).unwrap(), first);
    let stored = PrivateKey::from_openssh(&*first.private_key).unwrap();
    assert!(!stored.is_encrypted());
    assert_eq!(fingerprint(stored.public_key()), first.fingerprint);
}

#[test]
fn debug_output_leaves_out_the_private_key() {
    let key = generate().unwrap();
    let shown = format!("{key:?}");
    assert!(shown.contains("ssh-ed25519") && shown.contains(&key.fingerprint), "{shown}");
    assert!(!shown.contains("PRIVATE"), "{shown}");
}

#[test]
fn key_secrets() {
    let key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n";
    let secret = encode_key_secret(key);
    assert_eq!(secret.as_slice(), b"netvfs-key-v1:LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0KYWJjCg==");
    assert!(is_key_secret(&secret));
    assert_eq!(decode_key_secret(&secret).unwrap().as_slice(), key);
    assert_eq!(decode_key_secret(b"netvfs-key-v1:YQ==").unwrap().as_slice(), b"a");
    for bad in [
        &b"netvfs-key-v1:"[..],
        b"netvfs-key-v1:YQ",
        b"netvfs-key-v1:YR==",
        b"netvfs-key-v1:Y Q==",
        b"netvfs-key-v1:%%%",
        b"netvfs-key-v2:YQ==",
        b"password",
        b"",
    ] {
        assert_eq!(decode_key_secret(bad), None, "{}", String::from_utf8_lossy(bad));
    }
    assert!(is_key_secret(b"netvfs-key-v1:"));
    assert!(!is_key_secret(b"netvfs-key-v"));
    assert!(!is_key_secret(b" netvfs-key-v1:YQ=="));
    assert_eq!(encode_key_secret(b"").as_slice(), b"netvfs-key-v1:");
}
