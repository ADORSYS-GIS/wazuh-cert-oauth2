#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tokio::fs::{OpenOptions, create_dir_all};
use tokio::io::AsyncWriteExt;
use wazuh_cert_oauth2_model::models::errors::AppResult;

/// Restrict a Windows secret file to its owner, LocalSystem and Administrators.
///
/// The Wazuh agent service runs as LocalSystem by default and must keep read
/// access, while other local users (for example the inherited `Users` group)
/// must not be able to read the token.
#[cfg(windows)]
fn harden_secret_acl(path: &Path) -> AppResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SetFileSecurityW,
    };

    // D:P          -> protected DACL (inheritance disabled)
    // (A;;FA;;;SY) -> full control for LocalSystem
    // (A;;FA;;;BA) -> full control for Administrators
    // (A;;FA;;;OW) -> full control for the file owner (Owner Rights)
    const SECRET_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

    let sddl: Vec<u16> = SECRET_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }

        let result = SetFileSecurityW(
            wide_path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        // Capture the error before LocalFree can overwrite it.
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);

        if result == 0 {
            return Err(error.into());
        }
    }

    Ok(())
}

/// Save the one-shot Wazuh 5 enrollment token with owner-only permissions.
///
/// The agent consumes and deletes this file on its first start; it is a
/// credential and must never be world-readable.
pub async fn save_enrollment_token(path: &str, token: &str) -> AppResult<()> {
    log::info!("Writing enrollment token to file: {:?}", path);
    write_secret(path, token.as_bytes()).await
}

async fn write_secret(file_path: impl AsRef<Path>, contents: &[u8]) -> AppResult<()> {
    let path = file_path.as_ref();
    create_parent_dir_if_not_exists(path).await?;

    let mut std_opts = OpenOptions::new();
    std_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        std_opts.mode(0o600);
    }
    let mut file = std_opts.open(path).await?;
    file.write_all(contents).await?;

    #[cfg(unix)]
    {
        // `OpenOptions::mode` only applies when the file is created. Enforce the
        // policy on pre-existing files too, so a previously world-readable token
        // is tightened on the next write.
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    }

    #[cfg(windows)]
    {
        harden_secret_acl(path)?;
    }

    Ok(())
}

/// Ensure the directory for the given file path exists.
async fn create_parent_dir_if_not_exists(file_path: impl AsRef<Path>) -> AppResult<()> {
    let parent_dir = Path::new(file_path.as_ref()).parent().unwrap();
    log::info!("Creating parent directory: {:?}", parent_dir);
    create_dir_all(parent_dir).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::save_enrollment_token;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::fs;

    fn unique_temp_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be monotonic")
            .as_nanos();
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "wazuh-client-save-test-{}-{nanos}-{unique}",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn save_enrollment_token_writes_token_file() {
        let dir = unique_temp_dir();
        let token_file = dir.join("nested").join("enrollment_token");

        save_enrollment_token(&token_file.to_string_lossy(), "TOKEN_TEXT")
            .await
            .expect("save should succeed");

        assert_eq!(
            fs::read_to_string(&token_file)
                .await
                .expect("token should exist"),
            "TOKEN_TEXT"
        );

        let _ = fs::remove_dir_all(dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_enrollment_token_restricts_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir();
        let token_file = dir.join("enrollment_token");

        save_enrollment_token(&token_file.to_string_lossy(), "TOKEN")
            .await
            .expect("save should succeed");

        let mode = std::fs::metadata(&token_file)
            .expect("token should exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "enrollment token must not be readable by others"
        );

        let _ = fs::remove_dir_all(dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_enrollment_token_tightens_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir();
        let token_file = dir.join("enrollment_token");

        fs::create_dir_all(&dir).await.expect("create dir");
        fs::write(&token_file, "OLD").await.expect("write token");
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod token");

        save_enrollment_token(&token_file.to_string_lossy(), "TOKEN")
            .await
            .expect("save should succeed");

        let mode = std::fs::metadata(&token_file)
            .expect("token should exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "an existing world-readable token must be tightened"
        );

        let _ = fs::remove_dir_all(dir).await;
    }
}
