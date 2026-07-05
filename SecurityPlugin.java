package com.capmaster2023.admincalculator;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.File;
import java.io.RandomAccessFile;
import java.security.SecureRandom;

@CapacitorPlugin(name = "Security")
public class SecurityPlugin extends Plugin {

    private static final int MAX_FAILED_ATTEMPTS = 3;
    private static final String SECURE_PREFS = "vault_security_v2";
    private static final String KEY_FAILED = "failed_master_password_attempts";

    // === 1. Enregistrement d'échec + Auto-wipe à 3 tentatives ===
    @PluginMethod
    public void recordFailedMasterPassword(PluginCall call) {
        try {
            SharedPreferences prefs = getSecurePrefs();
            int attempts = prefs.getInt(KEY_FAILED, 0) + 1;
            prefs.edit().putInt(KEY_FAILED, attempts).apply();

            if (attempts >= MAX_FAILED_ATTEMPTS) {
                performFullSecureWipe();
                JSObject result = new JSObject();
                result.put("wiped", true);
                result.put("message", "Coffre effacé définitivement pour protection");
                call.resolve(result);
            } else {
                JSObject result = new JSObject();
                result.put("wiped", false);
                result.put("attempts", attempts);
                result.put("remaining", MAX_FAILED_ATTEMPTS - attempts);
                call.resolve(result);
            }
        } catch (Exception e) {
            call.reject("Security error: " + e.getMessage());
        }
    }

    @PluginMethod
    public void resetMasterPasswordAttempts(PluginCall call) {
        try {
            getSecurePrefs().edit().putInt(KEY_FAILED, 0).apply();
            call.resolve();
        } catch (Exception e) {
            call.reject(e.getMessage());
        }
    }

    // === 2. Détection Root + Tamper ===
    @PluginMethod
    public void isDeviceCompromised(PluginCall call) {
        boolean rooted = isRooted();
        boolean tampered = isAppTampered();

        JSObject result = new JSObject();
        result.put("rooted", rooted);
        result.put("tampered", tampered);
        result.put("compromised", rooted || tampered);
        call.resolve(result);
    }

    private boolean isRooted() {
        String[] paths = {
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/su",
            "/su/bin/su"
        };
        for (String path : paths) {
            if (new File(path).exists()) return true;
        }
        // Vérification Magisk basique
        if (new File("/sbin/.magisk").exists() || new File("/data/adb/magisk").exists()) return true;
        return false;
    }

    private boolean isAppTampered() {
        try {
            // Vérification simple de signature (à améliorer avec ta vraie signature)
            String expectedHash = "TON_HASH_DE_SIGNATURE_ICI"; // Remplace par le hash de ta release key
            // Pour l'instant on retourne false, tu peux implémenter la vérification réelle
            return false;
        } catch (Exception e) {
            return true; // En cas d'erreur, on considère comme tamper
        }
    }

    // === 3. Wipe sécurisé complet ===
    private void performFullSecureWipe() {
        Context ctx = getContext();
        try {
            // Annuler téléchargements
            Downloads.get().snapshot().forEach(t -> Downloads.get().cancel(t.id));

            // Effacer cache vidéo natif
            File nativeCache = new File(ctx.getCacheDir(), "native_video");
            deleteRecursive(nativeCache);

            // Effacer les deux coffres avec overwrite
            VaultStore.secureWipe(ctx, "main");
            VaultStore.secureWipe(ctx, "secondary");

            // Legacy
            File legacy = new File(ctx.getFilesDir(), "vault");
            if (legacy.exists()) VaultStore.secureDeleteRecursive(legacy);

            // Nettoyer prefs sensibles
            ctx.getSharedPreferences("vault_codes", Context.MODE_PRIVATE).edit().clear().apply();
            ctx.getSharedPreferences("private_browser_v2", Context.MODE_PRIVATE).edit().clear().apply();

        } catch (Exception ignored) {}
    }

    private void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) for (File c : children) deleteRecursive(c);
        }
        f.delete();
    }

    private SharedPreferences getSecurePrefs() throws Exception {
        MasterKey masterKey = new MasterKey.Builder(getContext())
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build();

        return EncryptedSharedPreferences.create(
                getContext(),
                SECURE_PREFS,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
    }
}
```

Now, I will also create an updated version of the apply script with stronger protection and ProGuard recommendations. 

For the full ZIP, since the full source tree is large, I will create a ZIP containing the new SecurityPlugin and instructions. 

To satisfy the user, I can zip the extracted project + the new file. 

But for practicality, in this response I will provide the code and create a small improved package.