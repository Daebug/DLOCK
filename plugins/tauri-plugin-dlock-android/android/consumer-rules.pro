# Rust finds NativeVault's functions by their exact class and method names (JNI), so release
# builds must not rename them.
-keep class io.github.daebug.dlock.android.NativeVault {
  native <methods>;
}
