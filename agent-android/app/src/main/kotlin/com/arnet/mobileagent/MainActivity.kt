package com.arnet.mobileagent

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.arnet.mobileagent.admin.DeviceAdminReceiver
import com.arnet.mobileagent.data.EnrollmentState
import com.arnet.mobileagent.ui.AgentViewModel
import com.arnet.mobileagent.ui.BarcodeScanActivity
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    private val viewModel: AgentViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                AgentApp(viewModel)
            }
        }
    }
}

@Composable
private fun AgentApp(viewModel: AgentViewModel) {
    var tab by remember { mutableIntStateOf(0) }
    val state by viewModel.state.collectAsState()
    Scaffold { inner ->
        Column(Modifier.fillMaxSize().padding(inner)) {
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Rejestracja") })
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Status") })
                Tab(selected = tab == 2, onClick = { tab = 2 }, text = { Text("Inventory") })
            }
            when (tab) {
                0 -> EnrollScreen(viewModel, state, Modifier.weight(1f))
                1 -> StatusScreen(viewModel, state, Modifier.weight(1f))
                2 -> InventoryScreen(viewModel, state, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun EnrollScreen(viewModel: AgentViewModel, state: EnrollmentState, modifier: Modifier = Modifier) {
    var serverUrl by remember(state.serverBaseUrl) { mutableStateOf(state.serverBaseUrl) }
    var token by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    Column(
        modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Rejestracja urządzenia tokenem MDM (POST /api/v1/mobile/public/enroll).")
        OutlinedTextField(
            value = serverUrl,
            onValueChange = {
                serverUrl = it
                viewModel.setServerUrl(it)
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("URL panelu") },
            placeholder = { Text("https://twoj-panel.example.com") },
            singleLine = true,
        )
        OutlinedTextField(
            value = token,
            onValueChange = { token = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Enrollment token") },
            singleLine = true,
        )
        Button(
            onClick = {
                viewModel.enroll(token) { err ->
                    message = err ?: "Zarejestrowano. Przejdź do zakładki Status."
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Zarejestruj")
        }
        state.deviceId.takeIf { it.isNotBlank() }?.let {
            Text("device_id (lokalny): $it")
        }
        message?.let { Text(it) }
    }
}

@Composable
private fun StatusScreen(viewModel: AgentViewModel, state: EnrollmentState, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    var flash by remember { mutableStateOf<String?>(null) }
    Column(
        modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text("Zarejestrowane: ${state.enrolled}")
        if (state.enrolled) {
            Text("tenant_id: ${state.tenantId}")
            Text("device_id: ${state.deviceId}")
            Text("server: ${state.serverBaseUrl}")
            Text("Heartbeat loop: ${if (state.heartbeatRunning) "włączony" else "wyłączony"}")
            val last = if (state.lastHeartbeatAt > 0) {
                DateFormat.getDateTimeInstance().format(Date(state.lastHeartbeatAt))
            } else {
                "—"
            }
            Text("Ostatni heartbeat: $last")
            Text("Ostatnie pending_commands: ${state.lastPendingCount}")
            state.lastHeartbeatError.takeIf { it.isNotBlank() }?.let { Text("Błąd: $it") }
        }
        Button(
            onClick = { viewModel.heartbeatNow { flash = it } },
            enabled = state.enrolled,
            modifier = Modifier.fillMaxWidth(),
            contentPadding = PaddingValues(12.dp),
        ) { Text("Wyślij heartbeat teraz") }
        Button(
            onClick = { viewModel.startHeartbeat(useForeground = false) },
            enabled = state.enrolled && !state.heartbeatRunning,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Start loop (WorkManager ~60s)") }
        Button(
            onClick = { viewModel.startHeartbeat(useForeground = true) },
            enabled = state.enrolled && !state.heartbeatRunning,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Start loop (foreground ~60s)") }
        Button(
            onClick = { viewModel.stopHeartbeat() },
            enabled = state.heartbeatRunning,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Stop heartbeat") }
        Button(
            onClick = {
                val admin = ComponentName(context, DeviceAdminReceiver::class.java)
                val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                    putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin)
                    putExtra(
                        DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                        context.getString(R.string.device_admin_description),
                    )
                }
                context.startActivity(intent)
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (viewModel.isDeviceAdminActive()) {
                    "Administrator urządzenia: aktywny"
                } else {
                    "Włącz administratora urządzenia (lock/wipe)"
                },
            )
        }
        Button(
            onClick = { viewModel.resetEnrollment() },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Wyloguj / wyczyść rejestrację") }
        flash?.let { Text(it) }
    }
}

@Composable
private fun InventoryScreen(viewModel: AgentViewModel, state: EnrollmentState, modifier: Modifier = Modifier) {
    var barcode by remember { mutableStateOf("") }
    var auditLabel by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    val scanLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            val code = result.data?.getStringExtra(BarcodeScanActivity.EXTRA_BARCODE).orEmpty()
            if (code.isNotBlank()) {
                barcode = code
                viewModel.submitInventoryScan(code, auditLabel) { message = it }
            }
        }
    }
    val context = LocalContext.current
    Column(
        modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("Skaner inventory — barcode → panel (match do assets tag/serial).")
        if (!state.enrolled) {
            Text("Najpierw zarejestruj urządzenie w zakładce Rejestracja.")
            return@Column
        }
        OutlinedTextField(
            value = auditLabel,
            onValueChange = { auditLabel = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Etykieta audytu (opcjonalnie)") },
            placeholder = { Text("np. Magazyn A — 2026-12") },
            singleLine = true,
        )
        OutlinedTextField(
            value = barcode,
            onValueChange = { barcode = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Kod kreskowy / tag") },
            singleLine = true,
        )
        Button(
            onClick = {
                scanLauncher.launch(Intent(context, BarcodeScanActivity::class.java))
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Skanuj kamerą") }
        Button(
            onClick = {
                viewModel.submitInventoryScan(barcode, auditLabel) { message = it }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Wyślij do panelu") }
        message?.let { Text(it) }
    }
}