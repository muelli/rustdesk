use std::env;
use librustdesk::*;
use hbb_common;
use hbb_common::sodiumoxide;
use hbb_common::sodiumoxide::base64;
use hbb_common::config::PeerConfig;

//use machine_uid;

const VERSION_LEN: usize = 2;

pub fn symmetric_crypt(data: &[u8], encrypt: bool) -> Result<Vec<u8>, ()> {
    use sodiumoxide::crypto::secretbox;
    use std::convert::TryInto;

    let mut keybuf = hbb_common::get_uuid();
    dbg! (&keybuf);
    keybuf.resize(secretbox::KEYBYTES, 0);
    let key = secretbox::Key(keybuf.try_into().map_err(|_| ())?);
    let nonce = secretbox::Nonce([0; secretbox::NONCEBYTES]);

    if encrypt {
        Ok(secretbox::seal(data, &nonce, &key))
    } else {
        secretbox::open(data, &nonce, &key)
    }
}


pub fn decrypt_str_or_original(s: &str, current_version: &str) -> (String, bool, bool) {
    if s.len() > VERSION_LEN {
        if s.starts_with("00") {
            if let Ok(v) = decrypt(s[VERSION_LEN..].as_bytes()) {
                return (
                    String::from_utf8_lossy(&v).to_string(),
                    true,
                    "00" != current_version,
                );
            }
        }
    }

    (s.to_owned(), false, !s.is_empty())
}


pub fn decrypt_vec_or_original(v: &[u8], current_version: &str) -> (Vec<u8>, bool, bool) {
    if v.len() > VERSION_LEN {
        let version = String::from_utf8_lossy(&v[..VERSION_LEN]);
        println! ("Versoin: {}", version);
        if version == "00" {
            if let Ok(v) = decrypt(&v[VERSION_LEN..]) {
                return (v, true, version != current_version);
            }
        }
    }

    (v.to_owned(), false, !v.is_empty())
}

fn decrypt(v: &[u8]) -> Result<Vec<u8>, ()> {
    if !v.is_empty() {
        base64::decode(v, base64::Variant::Original).and_then(|v| symmetric_crypt(&v, false))
    } else {
        Err(())
    }
}


fn main() {
    //let uid = machine_uid::get();
    let uid = "";
    println!("Hello World! {}", uid);

    let args: Vec<String> = env::args().collect();

    let query = &args[1];

    //let f = crate::password_security::decrypt_str_or_original;

    println!("Searching for {query}");

    let password = [
        48,
        48,
        74,
        119,
        115,
        104,
        82,
        77,
        80,
        68,
        56,
        109,
        98,
        55,
        118,
        97,
        85,
        70,
        87,
        85,
        106,
        121,
        101,
        86,
        110,
        110,
        52,
        56,
        90,
        98,
        66,
        57,
        74,
        69,
        65,
        121,
        52,
        49,
        70,
        120,
        65,
        68,
        97,
        111,
        84,
        81,
        104,
        113,
        79,
        55,
        122,
        104,
        76,
        78,
        66,
        70,
        55,
        80,
        57,
        43,
        69,
        57,
        70,
        116,
        111,
        110,
    ];

    let pwstr: Vec<u8> = password.into();

    let pc = PeerConfig::load("14141121");
    let pcid = "14141121";
    println!("{:?}", hbb_common::config::PeerConfig::load(&pcid));
    //let pc = PeerConfig::load(pcid);
    let pw = pc.password;
    dbg! ("PeerConfig pw: {} {}", &pw, String::from_utf8_lossy(&pw));
    //crate
    let (decrypted, success, reencrypt) = decrypt_vec_or_original(&password, "00");
    //let (decrypted, success, reencrypt) = decrypt_str_or_original(password, "00");
    //let dec_s = String::from_utf8_lossy(&decrypted.into()).to_string();
    let dec = decrypted;
    //println
    dbg! ("dec ({}): {}", success, dec);

}
