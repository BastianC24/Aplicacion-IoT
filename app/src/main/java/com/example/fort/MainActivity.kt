package com.appseguridad.smartlockcontrol

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Bundle
import android.util.Base64
import android.widget.*
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

class MainActivity : AppCompatActivity() {

    private lateinit var bluetoothAdapter: BluetoothAdapter
    private lateinit var securePrefs: SharedPreferences

    private lateinit var btnConnect: Button
    private lateinit var btnDisconnect: Button
    private lateinit var btnOpen: Button
    private lateinit var btnClose: Button
    private lateinit var btnViewDevices: Button
    private lateinit var btnLogout: Button
    private lateinit var txtStatus: TextView
    private lateinit var txtDevices: TextView

    private val REQUEST_ENABLE_BT = 1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        btnConnect = findViewById(R.id.btnConnect)
        btnDisconnect = findViewById(R.id.btnDisconnect)
        btnOpen = findViewById(R.id.btnOpen)
        btnClose = findViewById(R.id.btnClose)
        btnViewDevices = findViewById(R.id.btnViewDevices)
        btnLogout = findViewById(R.id.btnLogout)
        txtStatus = findViewById(R.id.txtStatus)
        txtDevices = findViewById(R.id.txtDevices)

        // Configurar almacenamiento cifrado
        val masterKey = MasterKey.Builder(this)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        securePrefs = EncryptedSharedPreferences.create(
            this,
            "secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )

        // Bluetooth
        bluetoothAdapter = BluetoothAdapter.getDefaultAdapter()

        btnConnect.setOnClickListener { connectBluetooth() }
        btnDisconnect.setOnClickListener { disconnectBluetooth() }
        btnViewDevices.setOnClickListener { showPairedDevices() }
        btnOpen.setOnClickListener { showPasswordDialog() }
        btnClose.setOnClickListener {
            Toast.makeText(this, "🔒 Cerradura cerrada", Toast.LENGTH_SHORT).show()
        }
        btnLogout.setOnClickListener {
            securePrefs.edit().putBoolean("logged_in", false).apply()
            startActivity(Intent(this, LoginActivity::class.java))
            finish()
        }
    }

    private fun connectBluetooth() {
        if (bluetoothAdapter == null) {
            Toast.makeText(this, "Bluetooth no disponible", Toast.LENGTH_SHORT).show()
            return
        }
        if (!bluetoothAdapter.isEnabled) {
            val enableIntent = Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
            startActivityForResult(enableIntent, REQUEST_ENABLE_BT)
        } else {
            txtStatus.text = "Estado: Bluetooth activado"
        }
    }

    private fun disconnectBluetooth() {
        if (bluetoothAdapter.isEnabled) {
            bluetoothAdapter.disable()
            txtStatus.text = "Estado: Desconectado"
        } else {
            Toast.makeText(this, "Bluetooth ya está desconectado", Toast.LENGTH_SHORT).show()
        }
    }

    private fun showPairedDevices() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT)
            != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.BLUETOOTH_CONNECT),
                2
            )
            return
        }

        val pairedDevices: Set<BluetoothDevice>? = bluetoothAdapter.bondedDevices
        if (pairedDevices.isNullOrEmpty()) {
            txtDevices.text = "No hay dispositivos emparejados"
        } else {
            val devicesList = pairedDevices.joinToString("\n") { it.name }
            txtDevices.text = "Dispositivos conectados:\n$devicesList"
        }
    }

    private fun showPasswordDialog() {
        val input = EditText(this)
        input.hint = "Ingrese su contraseña"
        input.inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD

        AlertDialog.Builder(this)
            .setTitle("Verificación requerida")
            .setMessage("Ingrese su contraseña para abrir la cerradura")
            .setView(input)
            .setPositiveButton("Verificar") { _, _ ->
                val enteredPass = input.text.toString()
                if (checkPassword(enteredPass)) {
                    Toast.makeText(this, "🔓 Cerradura abierta", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(this, "Contraseña incorrecta", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun checkPassword(inputPass: String): Boolean {
        val savedHash = securePrefs.getString("pass_hash", null)
        val savedSalt = securePrefs.getString("pass_salt", null)

        if (savedHash == null || savedSalt == null) return false

        val decodedSalt = Base64.decode(savedSalt, Base64.NO_WRAP)
        val inputHash = hashPassword(inputPass, decodedSalt)

        return MessageDigest.isEqual(
            Base64.decode(savedHash, Base64.NO_WRAP),
            inputHash
        )
    }

    private fun hashPassword(password: String, salt: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(salt)
        md.update(password.toByteArray(StandardCharsets.UTF_8))
        return md.digest()
    }
}
