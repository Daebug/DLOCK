//! Functions the Kotlin class `io.github.daebug.dlock.android.NativeVault` calls directly (JNI),
//! for the parts of DLOCK that run outside the WebView: autofill and quick unlock. They work on
//! the same vault session as the UI ([`shared::SESSION`]).
//!
//! Each function's name is `Java_<package>_<class>_<method>` so Android can find it. Errors are
//! thrown to Kotlin as `IllegalStateException` with a secret-free message (a wrong master password
//! as `SecurityException`).

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jbyteArray, jint, jstring};

use crate::shared::{self, SESSION, UnlockError};

/// `NativeVault.init(dataDir)`: points the shared session at `vault.kdbx` in DLOCK's data folder
/// (the same folder Tauri uses; anything else is refused).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_init<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
) {
    let result = read_string(&mut env, &data_dir).and_then(|dir| SESSION.init(dir.as_ref()));
    if throw_on_error(&mut env, result).is_some() {
        // Autofill may run without DLOCK's UI, so the auto-lock thread must run here too.
        SESSION.start_checker();
    }
}

/// `NativeVault.isUnlocked()`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_isUnlocked<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    match throw_on_error(&mut env, SESSION.is_unlocked()) {
        Some(true) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

/// `NativeVault.unlock(password)`: unlocks with the master password as UTF-8 bytes, then
/// overwrites the Kotlin array with zeros (also on failure). Slow (Argon2). A wrong password throws
/// `SecurityException`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_unlock<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    password: JByteArray<'local>,
) {
    let bytes = env.convert_byte_array(&password);
    let wiped = env
        .get_array_length(&password)
        .and_then(|len| env.set_byte_array_region(&password, 0, &vec![0; len as usize]));
    let result = match (bytes, wiped) {
        (Ok(bytes), Ok(())) => SESSION.unlock(bytes),
        _ => Err(UnlockError::Other("internal error: the password wasn't sent correctly".into())),
    };
    if result == Err(UnlockError::WrongPassword) {
        let _ = env.throw_new("java/lang/SecurityException", UnlockError::WrongPassword.to_string());
    } else {
        throw_on_error(&mut env, result.map_err(|err| err.to_string()));
    }
}

/// `NativeVault.passwordForWrap()`: the master password as UTF-8 bytes, only while unlocked, for
/// encrypting it with the Keystore (fingerprint unlock). Kotlin must zero the array after use.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_passwordForWrap<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    let result = SESSION.password_for_wrap().and_then(|bytes| {
        env.byte_array_from_slice(&bytes)
            .map_err(|_| "internal error: the password couldn't be passed on".to_string())
    });
    throw_on_error(&mut env, result).map_or(std::ptr::null_mut(), |array| array.into_raw())
}

/// `NativeVault.quickUnlockEnabled()`: whether fingerprint unlock is turned on in the settings.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_quickUnlockEnabled<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    match throw_on_error(&mut env, SESSION.settings()) {
        Some(settings) if settings.quick_unlock => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

/// `NativeVault.masterPasswordDays()`: days fingerprint unlock works after a master-password unlock.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_masterPasswordDays<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jint {
    throw_on_error(&mut env, SESSION.settings())
        .map_or(0, |settings| jint::try_from(settings.master_password_days).unwrap_or(jint::MAX))
}

/// `NativeVault.wentToBackground()`: no DLOCK screen is visible anymore; starts the background
/// lock time.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_wentToBackground<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    throw_on_error(&mut env, SESSION.went_to_background());
}

/// `NativeVault.cameToForeground()`: a DLOCK screen is visible again (locks first if the
/// background time ran out).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_cameToForeground<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    throw_on_error(&mut env, SESSION.came_to_foreground());
}

/// `NativeVault.screenTurnedOff()`: locks if the "lock when the screen turns off" setting is on.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_screenTurnedOff<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    throw_on_error(&mut env, SESSION.screen_turned_off());
}

/// `NativeVault.noteActivity()`: autofill was used; restarts the inactivity time.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_noteActivity<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    throw_on_error(&mut env, SESSION.note_activity());
}

/// `NativeVault.classifyFields(fieldsJson)`: which form fields are username, password and 2FA code.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_classifyFields<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    fields_json: JString<'local>,
) -> jstring {
    let result = read_string(&mut env, &fields_json).and_then(|json| shared::classify_form(&json));
    string_or_throw(&mut env, result)
}

/// `NativeVault.autofillMatches(requestJson)`: the entries for the asking app or website.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_autofillMatches<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
) -> jstring {
    let result = read_string(&mut env, &request_json).and_then(|json| SESSION.autofill_matches(&json));
    string_or_throw(&mut env, result)
}

/// `NativeVault.autofillChooser()`: every entry, for "Choose from DLOCK…".
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_autofillChooser<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let result = SESSION.autofill_chooser();
    string_or_throw(&mut env, result)
}

/// `NativeVault.autofillValues(id)`: username, password and current 2FA code of the picked entry.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_autofillValues<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    id: JString<'local>,
) -> jstring {
    let result = read_string(&mut env, &id).and_then(|id| SESSION.autofill_values(&id));
    string_or_throw(&mut env, result)
}

/// `NativeVault.rememberApp(id, packageName)`: adds the app to the entry and saves the vault.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_rememberApp<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    id: JString<'local>,
    package: JString<'local>,
) {
    let result = read_string(&mut env, &id).and_then(|id| {
        let package = read_string(&mut env, &package)?;
        SESSION.remember_app(&id, &package)
    });
    throw_on_error(&mut env, result);
}

/// `NativeVault.isBrowser(packageName)`: whether DLOCK trusts this app's web domains (a browser).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_isBrowser<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    package: JString<'local>,
) -> jboolean {
    let package = read_string(&mut env, &package);
    match throw_on_error(&mut env, package) {
        Some(package) if dlock_core::autofill::is_browser(&package) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

/// `NativeVault.passkeyMatches(requestJson, origin)`: passkeys for a sign-in request as JSON.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_passkeyMatches<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    origin: JString<'local>,
) -> jstring {
    let result = read_string(&mut env, &request_json).and_then(|json| {
        let origin = read_string(&mut env, &origin)?;
        SESSION.passkey_matches(&json, &origin)
    });
    string_or_throw(&mut env, result)
}

/// `NativeVault.passkeyRegister(requestJson, origin, clientDataHash, userVerified)`: creates a
/// passkey (saves the vault) and returns the registration response JSON.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_passkeyRegister<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    origin: JString<'local>,
    client_data_hash: JString<'local>,
    user_verified: jboolean,
) -> jstring {
    let result = read_string(&mut env, &request_json).and_then(|json| {
        let origin = read_string(&mut env, &origin)?;
        let hash = read_string(&mut env, &client_data_hash)?;
        SESSION.passkey_register(&json, &origin, &hash, user_verified == JNI_TRUE)
    });
    string_or_throw(&mut env, result)
}

/// `NativeVault.passkeySignIn(entryId, requestJson, origin, clientDataHash, userVerified)`: the
/// sign-in (assertion) response JSON.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_daebug_dlock_android_NativeVault_passkeySignIn<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    entry_id: JString<'local>,
    request_json: JString<'local>,
    origin: JString<'local>,
    client_data_hash: JString<'local>,
    user_verified: jboolean,
) -> jstring {
    let result = read_string(&mut env, &entry_id).and_then(|id| {
        let json = read_string(&mut env, &request_json)?;
        let origin = read_string(&mut env, &origin)?;
        let hash = read_string(&mut env, &client_data_hash)?;
        SESSION.passkey_sign_in(&id, &json, &origin, &hash, user_verified == JNI_TRUE)
    });
    string_or_throw(&mut env, result)
}

fn read_string(env: &mut JNIEnv, text: &JString) -> Result<String, String> {
    env.get_string(text)
        .map(String::from)
        .map_err(|_| "internal error: text from Kotlin couldn't be read".to_string())
}

/// Returns the text as a Java string, or throws the error and returns null.
fn string_or_throw(env: &mut JNIEnv, result: Result<impl AsRef<str>, String>) -> jstring {
    let result = result.and_then(|text| {
        env.new_string(text.as_ref()).map_err(|_| "internal error: the answer couldn't be passed on".to_string())
    });
    throw_on_error(env, result).map_or(std::ptr::null_mut(), |text| text.into_raw())
}

/// Returns the value, or throws an `IllegalStateException` with the error message to Kotlin.
fn throw_on_error<T>(env: &mut JNIEnv, result: Result<T, String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(message) => {
            // Fails only if an exception is already pending, which Kotlin then receives instead.
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            None
        }
    }
}
