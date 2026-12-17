use crate::DevError;

#[cfg(target_os = "windows")]
use std::ptr;

#[cfg(target_os = "windows")]
fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn target_key(scope: &str, id: &str) -> String {
    format!("NEXUS/{scope}/{id}")
}

#[cfg(target_os = "windows")]
pub fn store_secret(scope: &str, id: &str, username: &str, secret: &str) -> Result<(), DevError> {
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    if secret.is_empty() {
        return Err(DevError::InvalidInput(
            "Nilai rahasia tidak boleh kosong.".to_string(),
        ));
    }

    let target = target_key(scope, id);
    let mut target_w = to_wide(&target);
    let mut user_w = to_wide(username);
    let mut secret_bytes = secret.as_bytes().to_vec();

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: ptr::null_mut(),
        LastWritten: Default::default(),
        CredentialBlobSize: u32::try_from(secret_bytes.len())
            .map_err(|_| DevError::CredentialFailed("Rahasia terlalu panjang.".to_string()))?,
        CredentialBlob: secret_bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: user_w.as_mut_ptr(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err(DevError::CredentialFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn has_secret(scope: &str, id: &str) -> bool {
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = to_wide(&target_key(scope, id));
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok != 0 && !cred_ptr.is_null() {
        unsafe { CredFree(cred_ptr as *const core::ffi::c_void) };
        true
    } else {
        false
    }
}

#[cfg(target_os = "windows")]
pub fn read_secret(scope: &str, id: &str) -> Result<Option<String>, DevError> {
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = to_wide(&target_key(scope, id));
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(1168) {
            return Ok(None);
        }
        return Err(DevError::CredentialFailed(err.to_string()));
    }
    if cred_ptr.is_null() {
        return Ok(None);
    }

    let val = unsafe {
        let cred = &*cred_ptr;
        let len = cred.CredentialBlobSize as usize;
        let secret = if cred.CredentialBlob.is_null() || len == 0 {
            String::new()
        } else {
            let bytes = std::slice::from_raw_parts(cred.CredentialBlob, len);
            String::from_utf8_lossy(bytes).into_owned()
        };
        CredFree(cred_ptr as *const core::ffi::c_void);
        secret
    };
    Ok(Some(val))
}

#[cfg(target_os = "windows")]
pub fn delete_secret(scope: &str, id: &str) -> Result<(), DevError> {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target_w = to_wide(&target_key(scope, id));
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        // ERROR_NOT_FOUND (1168) is safe to ignore on cleanup
        if err.raw_os_error() != Some(1168) {
            return Err(DevError::CredentialFailed(err.to_string()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn store_secret(
    _scope: &str,
    _id: &str,
    _username: &str,
    _secret: &str,
) -> Result<(), DevError> {
    Err(DevError::CredentialFailed(
        "Hanya didukung di Windows Credential Manager.".to_string(),
    ))
}

#[cfg(not(target_os = "windows"))]
pub fn has_secret(_scope: &str, _id: &str) -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn read_secret(_scope: &str, _id: &str) -> Result<Option<String>, DevError> {
    Ok(None)
}

#[cfg(not(target_os = "windows"))]
pub fn delete_secret(_scope: &str, _id: &str) -> Result<(), DevError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_checks_and_deletes_windows_credential() {
        let id = format!("test-profile-{}", std::process::id());
        assert!(!has_secret("ssh-test", &id));
        store_secret("ssh-test", &id, "testuser", "dummy_passphrase_only")
            .expect("store credential");
        assert!(has_secret("ssh-test", &id));
        delete_secret("ssh-test", &id).expect("delete credential");
        assert!(!has_secret("ssh-test", &id));
    }
}
