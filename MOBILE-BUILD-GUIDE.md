# META-MOON S.W — Cross-Platform Build & Release Guide

META-MOON S.W supports:
- **Web & PWA**: Windows, macOS, Linux, Android Chrome/Edge, iPhone/iPad Safari (Add to Home Screen), powered by `/public/manifest.webmanifest` and `/public/sw.js`.
- **Android Native Project (`/android`)**: Capacitor 7 Gradle project (`com.metamoonsw.app`).
- **iOS Native Project (`/ios`)**: Capacitor 7 Xcode project (`com.metamoonsw.app`).

---

## 1. Prerequisites
Because this server container does not include Java JDK, Android SDK, or macOS Xcode, the native `.apk` and `.ipa` binaries cannot be compiled inside the container directly. Compile them on a workstation or CI runner using the prepared `/android` and `/ios` projects below.

---

## 2. Building the Signed Android APK
1. Install Node.js 22+, Java JDK 17+, and Android Studio / Android SDK.
2. Build the web bundle and sync Capacitor:
   ```bash
   npm install
   npm run build
   npx cap sync android
   ```
3. Build the release APK with Gradle:
   ```bash
   cd android
   ./gradlew assembleRelease
   ```
   The unsigned/signed APK will be generated at:
   `android/app/build/outputs/apk/release/app-release.apk`
4. To enable immediate public one-click download from `/api/download-android-apk` and the in-app **Install App** modal, sign the APK with your Android keystore and copy it to:
   ```text
   releases/META-MOON-SW.apk
   ```

---

## 3. Building the iOS Application (iPhone & iPad)
1. On macOS with Xcode 15+ and CocoaPods installed:
   ```bash
   npm install
   npm run build
   npx cap sync ios
   cd ios/App && pod install
   ```
2. Open `ios/App/App.xcworkspace` in Xcode:
   ```bash
   npx cap open ios
   ```
3. Configure your Apple Developer Signing Team & Bundle Identifier (`com.metamoonsw.app`), then choose **Product -> Archive** to distribute via TestFlight or the App Store.

---

## 4. Desktop & Mobile PWA Installation
- **Windows / macOS / Linux**: Open META-MOON S.W in Chrome, Edge, or Brave and click the install icon in the address bar, or open **Install App** inside META-MOON S.W.
- **iPhone / iPad**: Open META-MOON S.W in Safari -> **Share** -> **Add to Home Screen**.
- **Android**: Install the signed APK once placed in `releases/META-MOON-SW.apk`, or install via Chrome's **Install App** prompt.
