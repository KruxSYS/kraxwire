//! Trust check for files and folders the updater reads while running as SYSTEM.
//!
//! `updater.json` decides which server the updater trusts, and the updates folder holds the setup
//! it runs as SYSTEM. Both must be writable by administrators and SYSTEM only. The Windows side
//! reads an object's owner and DACL as an SDDL string; this module decides from that string, so
//! the rules are testable anywhere:
//!
//! - the owner is SYSTEM, Administrators or TrustedInstaller (an owner can always rewrite the DACL);
//! - there is a DACL (no DACL = everyone has full access);
//! - every allow ACE that grants any write, delete, ownership or DACL right belongs to one of those
//!   three. Other principals may read and execute. Deny ACEs only take rights away.

/// The protected DACL the updater (and `--configure` from the installer) puts on its folders:
/// SYSTEM and Administrators full control, Users read and execute, nothing inherited.
pub const SECURE_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

const TRUSTED: &[&str] = &[
    "SY",
    "BA",
    "S-1-5-18",
    "S-1-5-32-544",
    // TrustedInstaller
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

// Access-mask bits that let a principal change an object or its contents.
const FILE_WRITE_DATA: u32 = 0x0002; // also FILE_ADD_FILE on folders
const FILE_APPEND_DATA: u32 = 0x0004; // also FILE_ADD_SUBDIRECTORY
const FILE_WRITE_EA: u32 = 0x0010;
const FILE_DELETE_CHILD: u32 = 0x0040;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const WRITE_BITS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | MAXIMUM_ALLOWED
    | GENERIC_ALL
    | GENERIC_WRITE;

fn trusted(sid: &str) -> bool {
    TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(sid))
}

/// Access mask of an SDDL rights field ("FA", "0x1200a9", "FRFX", "GRGX", ...).
fn rights_mask(r: &str) -> Result<u32, String> {
    if let Some(hex) = r.strip_prefix("0x").or_else(|| r.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).map_err(|_| format!("bad access mask {r}"));
    }
    if !r.len().is_multiple_of(2) {
        return Err(format!("bad rights {r}"));
    }
    let mut m = 0u32;
    for i in (0..r.len()).step_by(2) {
        m |= match &r[i..i + 2] {
            "GA" => GENERIC_ALL,
            "GW" => GENERIC_WRITE,
            "GR" => 0x8000_0000,
            "GX" => 0x2000_0000,
            "FA" => 0x001f_01ff,
            "FW" => 0x0012_0116,
            "FR" => 0x0012_0089,
            "FX" => 0x0012_00a0,
            "SD" => DELETE,
            "WD" => WRITE_DAC,
            "WO" => WRITE_OWNER,
            "RC" => 0x0002_0000,
            // Directory-service and registry rights: treat any unknown right as a write.
            other => return Err(format!("unexpected right {other}")),
        };
    }
    Ok(m)
}

/// Top-level SDDL sections: `O:`, `G:`, `D:`, `S:` (outside parentheses).
fn sections(sddl: &str) -> Vec<(char, &str)> {
    let b = sddl.as_bytes();
    let mut starts = Vec::new();
    let mut depth = 0i32;
    for i in 0..b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            c if depth == 0 && i + 1 < b.len() && b[i + 1] == b':' && b"OGDS".contains(&c) => {
                starts.push(i)
            }
            _ => {}
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(n, &i)| {
            let end = starts.get(n + 1).copied().unwrap_or(b.len());
            (b[i] as char, &sddl[i + 2..end])
        })
        .collect()
}

/// `Ok(())` when only SYSTEM / Administrators / TrustedInstaller can change the object described by
/// `sddl` (owner + DACL, as returned by ConvertSecurityDescriptorToStringSecurityDescriptorW).
pub fn admin_only(sddl: &str) -> Result<(), String> {
    let secs = sections(sddl);
    let owner = secs
        .iter()
        .find(|(k, _)| *k == 'O')
        .map(|(_, v)| *v)
        .ok_or_else(|| "no owner in the security descriptor".to_string())?;
    if !trusted(owner) {
        return Err(format!("owned by {owner}"));
    }
    let dacl = secs
        .iter()
        .find(|(k, _)| *k == 'D')
        .map(|(_, v)| *v)
        .ok_or_else(|| "no DACL (everyone has full access)".to_string())?;
    if dacl.starts_with("NO_ACCESS_CONTROL") {
        return Err("null DACL (everyone has full access)".into());
    }
    let mut rest = dacl;
    while let Some(open) = rest.find('(') {
        let close = rest[open..]
            .find(')')
            .ok_or("unterminated ACE in the security descriptor")?
            + open;
        let ace = &rest[open + 1..close];
        rest = &rest[close + 1..];
        let f: Vec<&str> = ace.split(';').collect();
        if f.len() < 6 {
            return Err(format!("bad ACE ({ace})"));
        }
        let (kind, rights, sid) = (f[0], f[2], f[5]);
        if matches!(kind, "D" | "OD" | "XD") {
            continue; // deny ACEs only take rights away
        }
        let mask = rights_mask(rights).unwrap_or(u32::MAX);
        if mask & WRITE_BITS != 0 && !trusted(sid) {
            return Err(format!("{sid} has write access ({rights})"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secure_dir_acl_is_admin_only() {
        assert_eq!(admin_only(SECURE_DIR_SDDL), Ok(()));
        // As Windows reports it back (inherited copy on a child file).
        assert_eq!(
            admin_only("O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)"),
            Ok(())
        );
        assert_eq!(
            admin_only("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"),
            Ok(())
        );
        assert_eq!(
            admin_only(
                "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:P(A;;FA;;;SY)"
            ),
            Ok(())
        );
    }

    #[test]
    fn programdata_default_acl_is_not() {
        // %ProgramData%'s default: Users may create files and folders, CREATOR OWNER gets full control.
        let pd = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x100116;;;BU)(A;OICIIO;FA;;;CO)";
        assert!(admin_only(pd).unwrap_err().contains("BU"));
    }

    #[test]
    fn user_owned_or_writable_objects_are_refused() {
        let user = "S-1-5-21-1004336348-1177238915-682003330-1001";
        assert!(admin_only(&format!("O:{user}D:(A;;FA;;;SY)"))
            .unwrap_err()
            .contains("owned by"));
        assert!(admin_only(&format!("O:BAD:(A;;FA;;;SY)(A;;FA;;;{user})")).is_err());
        assert!(admin_only("O:BAD:(A;;FW;;;BU)").is_err());
        assert!(admin_only("O:BAD:(A;;GA;;;WD)").is_err());
        assert!(admin_only("O:BAD:(A;;0x2;;;AU)").is_err());
        assert!(admin_only("O:BAD:(A;;WD;;;IU)").is_err());
        assert!(admin_only("O:BAD:(A;;SD;;;BU)").is_err());
        assert!(
            admin_only("O:BAD:(A;;RPWP;;;BU)").is_err(),
            "unknown rights count as write"
        );
        assert!(admin_only("O:BAD:NO_ACCESS_CONTROL").is_err());
        assert!(admin_only("O:BA").is_err());
        assert!(admin_only("D:(A;;FA;;;SY)").is_err());
        assert!(admin_only("O:BAG:SYD:(A;;FA;;;SY)(A;;FW;;;S-1-5-21-1-2-3-1001)").is_err());
        assert_eq!(
            admin_only("O:BAG:SYD:P(A;;FA;;;SY)S:(AU;SA;FA;;;WD)"),
            Ok(())
        );
    }

    #[test]
    fn deny_aces_and_read_rights_are_fine() {
        assert_eq!(
            admin_only("O:BAD:(D;;FA;;;BU)(A;;FA;;;SY)(A;;GRGX;;;WD)"),
            Ok(())
        );
    }
}
