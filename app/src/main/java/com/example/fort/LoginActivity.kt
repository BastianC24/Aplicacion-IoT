package com.appseguridad.smartlockcontrol

import android.content.Intent
import android.os.Bundle
import android.util.Base64
import android.widget.*
import androidx.appcompat.app.AppCompatActivity
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

class LoginActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "secure_prefs"
        private const val KEY_USER = "user"
        private const val KEY_PASS_HASH = "pass_hash"
        private const val KEY_SALT = "pass_salt"
        private const val KEY_LOGGED_IN = "logged_in"
    }

    private lateinit var securePrefs: EncryptedSharedPreferences

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_login)

        // Crear master key para cifrado
        val masterKey = MasterKey.Builder(this)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        @Suppress("UNCHECKED_CAST")
        securePrefs = EncryptedSharedPreferences.create(
            this,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        ) as EncryptedSharedPreferences

        val usernameInput = findViewById<EditText>(R.id.etUsername)
        val passwordInput = findViewById<EditText>(R.id.etPassword)
        val btnLogin = findViewById<Button>(R.id.btnLogin)
        val btnRegister = findViewById<Button>(R.id.btnRegister)

        // Si ya está logueado, ir directo al MainActivity
        if (securePrefs.getBoolean(KEY_LOGGED_IN, false)) {
            startActivity(Intent(this, MainActivity::class.java))
            finish()
        }

        // Registrar usuario (solo una vez)
        btnRegister.setOnClickListener {
            val user = usernameInput.text.toString().trim()
            val pass = passwordInput.text.toString().trim()
            if (user.isEmpty() || pass.isEmpty()) {
                Toast.makeText(this, "Complete todos los campos", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            val salt = generateSalt()
            val hash = hashPassword(pass, salt)
            securePrefs.edit()
                .putString(KEY_USER, user)
                .putString(KEY_SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
                .putString(KEY_PASS_HASH, Base64.encodeToString(hash, Base64.NO_WRAP))
                .apply()

            Toast.makeText(this, "Usuario registrado correctamente", Toast.LENGTH_SHORT).show()
        }

        // Iniciar sesión
        btnLogin.setOnClickListener {
            val user = usernameInput.text.toString().trim()
            val pass = passwordInput.text.toString().trim()

            val savedUser = securePrefs.getString(KEY_USER, null)
            val savedSalt = securePrefs.getString(KEY_SALT, null)
            val savedHash = securePrefs.getString(KEY_PASS_HASH, null)

            if (savedUser == null || savedHash == null || savedSalt == null) {
                Toast.makeText(this, "No hay usuario registrado", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            val salt = Base64.decode(savedSalt, Base64.NO_WRAP)
            val inputHash = hashPassword(pass, salt)

            if (savedUser == user && MessageDigest.isEqual(
                    Base64.decode(savedHash, Base64.NO_WRAP),
                    inputHash
                )
            ) {
                securePrefs.edit().putBoolean(KEY_LOGGED_IN, true).apply()
                startActivity(Intent(this, MainActivity::class.java))
                finish()
            } else {
                Toast.makeText(this, "Usuario o contraseña incorrectos", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun generateSalt(): ByteArray {
        val s = ByteArray(16)
        SecureRandom().nextBytes(s)
        return s
    }

    private fun hashPassword(password: String, salt: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(salt)
        md.update(password.toByteArray(StandardCharsets.UTF_8))
        return md.digest()
    }
}
