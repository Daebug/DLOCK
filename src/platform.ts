/** Whether DLOCK runs on Android (the WebView's user agent says so); otherwise it's Windows. */
export const isAndroid = /android/i.test(navigator.userAgent);
