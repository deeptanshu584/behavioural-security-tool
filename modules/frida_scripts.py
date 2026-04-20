
# Frida instrumentation script for Android behavioral analysis
# This script hooks into common Android APIs to detect suspicious activity

FRIDA_JS = """
rpc.exports = {
    start: function() {
        console.log("[*] Frida instrumentation started");

        // 1. Hooking Network - URL Connection
        var URL = Java.use('java.net.URL');
        URL.$init.overload('java.lang.String').implementation = function(url) {
            send({type: 'NETWORK', data: 'URL: ' + url});
            return this.$init(url);
        };

        // 2. Hooking File System - File creation
        var File = Java.use('java.io.File');
        File.$init.overload('java.lang.String').implementation = function(path) {
            send({type: 'FILE', data: 'Access File: ' + path});
            return this.$init(path);
        };

        // 3. Hooking SMS - Send SMS
        var SmsManager = Java.use('android.telephony.SmsManager');
        SmsManager.sendTextMessage.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'android.app.PendingIntent', 'android.app.PendingIntent').implementation = function(dest, sc, text, sent, delivery) {
            send({type: 'SMS', data: 'To: ' + dest + ' | Text: ' + text});
            return this.sendTextMessage(dest, sc, text, sent, delivery);
        };

        // 4. Hooking Cryptography - AES etc.
        var Cipher = Java.use('javax.crypto.Cipher');
        Cipher.doFinal.overload('[B').implementation = function(input) {
            send({type: 'CRYPTO', data: 'Encryption/Decryption activity detected'});
            return this.doFinal(input);
        };
        
        // 5. Hooking Shell execution
        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
            send({type: 'SHELL', data: 'Executing command: ' + cmd});
            return this.exec(cmd);
        };
    }
};

// Comprehensive SSL Pinning Bypass Script
// This targets TrustManager, OkHttp, and WebView
const SSL_BYPASS_JS = `
Java.perform(function() {
    var array_list = Java.use("java.util.ArrayList");
    var ApiClient = Java.use('com.android.org.conscrypt.TrustManagerImpl');

    // 1. TrustManagerImpl Bypass
    try {
        ApiClient.checkTrustedRecursive.implementation = function(a1, a2, a3, a4, a5, a6) {
            console.log("[!] Bypassing TrustManagerImpl (checkTrustedRecursive)");
            return array_list.$new();
        }
    } catch (e) {}

    // 2. X509TrustManager Bypass
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var TrustManager = Java.registerClass({
        name: 'com.sensepost.test.TrustManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload('[Ljavax.net.ssl.TrustManager;', '[Ljavax.net.ssl.KeyManager;', 'java.security.SecureRandom').implementation = function(tm, km, sr) {
        console.log("[!] Bypassing SSLContext.init with custom TrustManager");
        return this.init([TrustManager.$new()], km, sr);
    }

    // 3. OkHttp Bypass (Common in modern apps)
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function(p1, p2) {
            console.log("[!] Bypassing OkHttp3 CertificatePinner: " + p1);
            return;
        };
    } catch (e) {}
});
`;

// Anti-Analysis Evasion (Stealth Mode)
// Hides Root, Frida, and Emulator traces from the app
const STEALTH_MODE_JS = `
Java.perform(function() {
    var RootPackages = ["com.noshufou.android.su", "com.noshufou.android.su.lite", "eu.chainfire.supersu", "com.koushikdutta.superuser", "com.thirdparty.superuser", "com.yellowes.su", "com.topjohnwu.magisk"];
    var RootBinaries = ["su", "busybox", "magisk", "daemonsu"];
    
    var PackageManager = Java.use("android.app.ApplicationPackageManager");
    var File = Java.use("java.io.File");
    var SystemProperties = Java.use("android.os.SystemProperties");

    // 1. Hide Root Packages
    PackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function(pkgName, flags) {
        if (RootPackages.indexOf(pkgName) !== -1) {
            console.log("[!] Hiding root-related package: " + pkgName);
            throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new(pkgName);
        }
        return this.getPackageInfo(pkgName, flags);
    };

    // 2. Hide Root Binaries (su, etc)
    File.$init.overload('java.lang.String').implementation = function(path) {
        for (var i = 0; i < RootBinaries.length; i++) {
            if (path.endsWith("/" + RootBinaries[i])) {
                console.log("[!] Hiding root binary path: " + path);
                return this.$init("/system/non_existent_file");
            }
        }
        return this.$init(path);
    };

    // 3. Spoof System Properties (Hide Emulator/Debuggable)
    SystemProperties.get.overload('java.lang.String').implementation = function(key) {
        if (key === "ro.debuggable") return "0";
        if (key === "ro.secure") return "1";
        if (key === "ro.build.tags") return "release-keys";
        return this.get(key);
    };

    // 4. Frida Detection Bypass (Hide Frida strings in memory)
    var String = Java.use("java.lang.String");
    String.contains.implementation = function(str) {
        if (str == "frida" || str == "gumjs") {
            console.log("[!] Hiding Frida string detection");
            return false;
        }
        return this.contains(str);
    };
});
`;
"""
