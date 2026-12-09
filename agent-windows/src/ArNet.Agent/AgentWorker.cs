using ArNet.Agent.Activity;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using ArNet.Agent.DataGuard;
using ArNet.Agent.Inventory;
using ArNet.Agent.Security;
using ArNet.Agent.Telemetry;
using ArNet.Agent.Tray;
using ArNet.Agent.Remote;
using ArNet.Agent.Update;

namespace ArNet.Agent;

/// <summary>
/// Main loop: enrollment (one-time token) → mTLS heartbeat every 60 s (±10 s jitter) → command pull →
/// inventory at start-up and every 6 h → telemetry (Security Event Log + WUA) → certificate renewal 14 days before expiry.
/// A revoked agent stops all activity until it is re-installed with a new enrollment token.
/// </summary>
public sealed class AgentWorker : BackgroundService
{
    private readonly AgentOptions _o;
    private readonly StateStore _states;
    private readonly IClientCertificateStore _certs;
    private readonly AgentApiClientFactory _factory;
    private readonly TelemetryService _telemetry;
    private readonly ILogger<AgentWorker> _log;
    private readonly ActivityService _activity;
    private AgentApiClient? _client;
    private AgentState _state = new();

    public AgentWorker(AgentOptions o, StateStore states, IClientCertificateStore certs, AgentApiClientFactory factory, TelemetryService telemetry, ILogger<AgentWorker> log)
    {
        _o = o; _states = states; _certs = certs; _factory = factory; _telemetry = telemetry; _log = log;
        _activity = new ActivityService(log);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        _log.LogInformation("Ar-Net Agent {Version} start. {Config}", AgentInfo.Version, _o.Describe());
        if (OperatingSystem.IsWindows())
        {
            AgentProtect.ApplyServiceRecovery(_log);
            if (!_o.IsScanServer)
            {
                TrayHub.Version = AgentInfo.Version;
                TrayHub.Start(_log);
                TrayLauncher.EnsureLogonTask(_log);
                TrayLauncher.TryStartInActiveSession(_log);
            }
            else
                _log.LogInformation("Scan server role: tray/Activity/DataGuard disabled; network probe enabled.");
        }
        var errs = _o.Validate(requireToken: false);
        if (errs.Count > 0)
        {
            foreach (var e in errs) _log.LogError("Błąd konfiguracji: {Err}", e);
            var regPath = _o.IsScanServer ? AgentOptions.ScanServerRegistryPath : AgentOptions.RegistryPath;
            _log.LogError("Agent nie wystartuje bez poprawnej konfiguracji (agent.json / rejestr HKLM\\{Path}).", regPath);
            return;
        }
        _state = _states.Load();
        var backoff = TimeSpan.FromSeconds(5);
        var nextInventory = DateTimeOffset.MinValue;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // Missing license used to wait 15m — too long after MSI/repair. Retry sooner.
                if (!await EnsureEnrolledAsync(ct)) { await Task.Delay(TimeSpan.FromMinutes(2), ct); continue; }
                _client ??= CreateClient();

                var (cpuPct, memPct, diskPct, netBps) = LiveMetrics.Sample();
                string? hbActiveUrl = null, hbActiveTitle = null;
                if (OperatingSystem.IsWindows() && !_o.IsScanServer)
                {
                    _activity.RefreshActiveTab();
                    var tab = _activity.GetActiveTabSnapshot();
                    if (!string.IsNullOrWhiteSpace(tab.ActiveUrl)) hbActiveUrl = tab.ActiveUrl;
                    if (!string.IsNullOrWhiteSpace(tab.ActiveTitle)) hbActiveTitle = tab.ActiveTitle;
                }
                var modules = _o.IsScanServer
                    ? new Dictionary<string, string>
                    {
                        ["role"] = AgentOptions.RoleScanServer,
                        ["heartbeat"] = "ok", ["inventory"] = "ok", ["commands"] = "pull",
                        ["network"] = "probe", ["activity"] = "off", ["dataguard"] = "off",
                        ["remote"] = "off", ["telemetry"] = "ok", ["patches"] = "off",
                    }
                    : new Dictionary<string, string>
                    {
                        ["role"] = AgentOptions.RoleEndpoint,
                        ["heartbeat"] = "ok", ["inventory"] = "ok", ["commands"] = "pull",
                        ["telemetry"] = "ok", ["patches"] = "ok", ["network"] = "probe",
                        ["remote"] = "desktop", ["activity"] = "ok",
                    };
                var hb = await _client.HeartbeatAsync(new HeartbeatRequest(AgentInfo.Version, InventoryCollector.UptimeSec(),
                    modules,
                    InventoryCollector.Hostname(), InventoryCollector.OsVersion(),
                    CpuPct: cpuPct, MemPct: memPct, DiskPct: diskPct, NetBps: netBps,
                    ActiveUrl: hbActiveUrl, ActiveTitle: hbActiveTitle), ct);
                ApplyAgentId(hb.AgentId);
                ApplyServerSignPubkey(hb.ServerSignPubkey);
                backoff = TimeSpan.FromSeconds(5);

                // Interactive ops (Pliki / procesy): pull commands BEFORE inventory/USB/telemetry
                // so operator wait is ~1 heartbeat, not heartbeat + heavy work.
                var hadPending = hb.CommandsPending > 0;
                if (hadPending)
                {
                    await ProcessCommandsAsync(ct);
                    // Burst: catch follow-up file_list clicks while operator browses.
                    for (var burst = 0; burst < 2; burst++)
                    {
                        await Task.Delay(120, ct);
                        await ProcessCommandsAsync(ct);
                    }
                }

                if (OperatingSystem.IsWindows() && !_o.IsScanServer)
                {
                    UsbPolicyEnforcer.Apply(hb.UsbPolicy, _log);
                    _activity.ApplyPolicy(hb.ActivityPolicy);
                    try { await _activity.SyncDynamicAsync(_client, ct); }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    { _log.LogWarning(ex, "WebFilter dynamic sync failed"); }
                }

                if (DateTimeOffset.UtcNow >= nextInventory)
                {
                    await SendInventoryAsync(ct);
                    nextInventory = DateTimeOffset.UtcNow + _o.InventoryInterval;
                }
                if (_telemetry.Due && !_o.IsScanServer)
                {
                    try { await _telemetry.RunOnceAsync(_client, ct); }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    { _log.LogWarning(ex, "Telemetria nieudana — ponowię w następnym cyklu."); _telemetry.ScheduleSoon(); }
                }
                if (OperatingSystem.IsWindows() && !_o.IsScanServer)
                {
                    try { await _activity.TickAndMaybeUploadAsync(_client, ct); }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    { _log.LogWarning(ex, "Activity sample/upload failed"); }
                }
                if (!_o.IsScanServer)
                    RelayDialout.MaybeStart(_client, hb.RelayRecommended, _log, ct);
                await FlushHelpdeskBroadcastAcksAsync(ct);
                if (hb.RenewRecommended) await RenewAsync(ct);

                // Idle 2s; with pending/recent commands 1s (was clamped to 3–5s → Pliki felt ~30s).
                var want = hb.HeartbeatIntervalSec > 0 ? hb.HeartbeatIntervalSec : 2;
                if (hadPending) want = Math.Min(want, 1);
                var interval = TimeSpan.FromSeconds(Math.Clamp(want, 1, 5));
                if (_o.HeartbeatInterval < interval) interval = _o.HeartbeatInterval; // dev override
                await Task.Delay(interval, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (AgentApiException ex) when (ex.IsRevoked)
            {
                _log.LogCritical("Agent został ODWOŁANY w panelu — zatrzymuję wszystkie operacje. Ponowna rejestracja wymaga nowego tokenu (reinstalacja).");
                _state.Revoked = true; _state.RevokedAt = DateTimeOffset.UtcNow; _states.Save(_state);
                ResetClient();
            }
            catch (AgentApiException ex) when (ex.NeedsReEnroll)
            {
                _log.LogError("Serwer odrzucił certyfikat agenta ({Code}). Wymagana ponowna rejestracja.", ex.Code);
                ResetClient();
                _state.CertThumbprint = null; _states.Save(_state);
                await Task.Delay(backoff, ct); backoff = Next(backoff);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AgentApiException or IOException)
            {
                _log.LogWarning("Brak połączenia z panelem ({Msg}{Inner}). Ponowię za {Sec} s.", ex.Message, ex.InnerException != null ? " → " + ex.InnerException.Message : "", (int)backoff.TotalSeconds);
                ResetClient();
                await Task.Delay(backoff, ct); backoff = Next(backoff);
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Nieoczekiwany błąd agenta.");
                ResetClient();
                await Task.Delay(backoff, ct); backoff = Next(backoff);
            }
        }
        ResetClient();
    }

    private static TimeSpan Next(TimeSpan b) => TimeSpan.FromSeconds(Math.Min(b.TotalSeconds * 2, 300));

    private void ResetClient() { _client?.Dispose(); _client = null; }

    private AgentApiClient CreateClient()
    {
        var cert = _certs.Load(_state.CertThumbprint!, _state.KeyName!)
                   ?? throw new AgentApiException(401, "unknown_certificate", "Brak certyfikatu klienta w magazynie");
        return _factory.WithCertificate(cert);
    }

    /// <returns>true when the agent has a usable identity.</returns>
    private async Task<bool> EnsureEnrolledAsync(CancellationToken ct)
    {
        var sameServer = string.Equals(_state.ServerUrl, _o.ServerUrl!.ToString(), StringComparison.OrdinalIgnoreCase);
        var hasLicense = !string.IsNullOrEmpty(_o.LicenseKey);
        var hasToken = !string.IsNullOrEmpty(_o.EnrollToken);
        // One-time token forces re-enroll; license key alone keeps identity when already enrolled.
        if (_state.IsEnrolled && !_state.Revoked && sameServer && !hasToken) return true;
        if (!hasLicense && !hasToken)
        {
            if (_state.Revoked) _log.LogWarning("Agent odwołany — zainstaluj ponownie z LICENSE_KEY klienta.");
            else
                _log.LogError(
                    "Agent nie jest zarejestrowany — ustaw LICENSE_KEY (AR-…) w HKLM\\{Reg} (rola={Role}, data={Data}).",
                    _o.IsScanServer ? AgentOptions.ScanServerRegistryPath : AgentOptions.RegistryPath,
                    _o.AgentRole,
                    _o.DataDir);
            return false;
        }
        var host = InventoryCollector.Hostname();
        _log.LogInformation("Rejestracja agenta {Host} w {Server} ({Via})…", host, _o.ServerUrl, hasLicense ? "license_key" : "enroll_token");
        var pending = _certs.CreateKeyAndCsr(host);
        EnrollResponse r;
        try
        {
            using var anon = _factory.Anonymous();
            r = await anon.EnrollAsync(new EnrollRequest(_o.EnrollToken, _o.LicenseKey, pending.CsrPem, host, InventoryCollector.MachineGuid(), InventoryCollector.OsVersion(), AgentInfo.Version), ct);
        }
        catch (AgentApiException ex) when (ex.Status is 400 or 401 or 403)
        {
            _certs.Remove(null, pending.KeyName);
            _log.LogError("Rejestracja odrzucona: {Code} — {Msg}. Sprawdź klucz licencji / limit stanowisk w panelu (O programie).", ex.Code, ex.Message);
            _o.ForgetEnrollToken();
            return false;
        }
        catch
        {
            _certs.Remove(null, pending.KeyName);
            throw;
        }
        var thumb = _certs.Install(pending, r.CertPem, r.CaChainPem);
        var old = (_state.CertThumbprint, _state.KeyName);
        _state = new AgentState
        {
            AgentId = r.AgentId, TenantId = r.TenantId, ServerUrl = _o.ServerUrl.ToString(), CertThumbprint = thumb, CertSerial = r.CertSerial,
            CertNotAfter = r.CertNotAfter, KeyName = pending.KeyName, EnrolledAt = DateTimeOffset.UtcNow,
            ServerSignPubkey = r.ServerSignPubkey,
        };
        _states.Save(_state);
        _o.ForgetEnrollToken();
        if (old.KeyName != null && old.KeyName != pending.KeyName) _certs.Remove(old.CertThumbprint, old.KeyName);
        _log.LogInformation("Zarejestrowano: agent_id={Id}, certyfikat ważny do {NotAfter:u}.", r.AgentId, r.CertNotAfter);
        ResetClient();
        return true;
    }

    private async Task SendInventoryAsync(CancellationToken ct)
    {
        await _client!.InventoryAsync(new InventoryRequest(DateTimeOffset.UtcNow, InventoryCollector.Collect()), ct);
        _state.LastInventoryAt = DateTimeOffset.UtcNow; _states.Save(_state);
        _log.LogInformation("Wysłano inwentaryzację.");
    }

    private void ApplyAgentId(string? agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId)) return;
        var normalized = agentId.Trim().ToLowerInvariant();
        if (string.Equals(_state.AgentId, normalized, StringComparison.Ordinal)) return;
        _log.LogWarning("Koryguję agent_id w state ({Old} → {New}) — wymagane do weryfikacji podpisów komend.", _state.AgentId, normalized);
        _state.AgentId = normalized;
        _states.Save(_state);
    }

    private void ApplyServerSignPubkey(string? pubkey)
    {
        if (string.IsNullOrWhiteSpace(pubkey)) return;
        if (pubkey == _state.ServerSignPubkey) return;
        _state.ServerSignPubkey = pubkey;
        _states.Save(_state);
        _log.LogInformation("Zaktualizowano server_sign_pubkey ({Len} B).", pubkey.Length);
    }

    private async Task ProcessCommandsAsync(CancellationToken ct)
    {
        var resp = await _client!.CommandsAsync(ct);
        ApplyServerSignPubkey(resp.ServerSignPubkey);
        foreach (var c in resp.Commands)
        {
            if (c.ExpiresAt <= DateTimeOffset.UtcNow) continue;
            if (!CommandVerifier.Verify(_state.ServerSignPubkey, _state.AgentId ?? "", c, out var verr))
            {
                // One retry after forcing pubkey from this commands response (covers stale state.json).
                ApplyServerSignPubkey(resp.ServerSignPubkey);
                if (!CommandVerifier.Verify(_state.ServerSignPubkey, _state.AgentId ?? "", c, out verr))
                {
                    _log.LogError("Odrzucono komendę {Id} ({Type}): {Err}", c.Id, c.Type, verr);
                    await _client.ResultAsync(c.Id, new CommandResult("failed", 3, "signature_rejected: " + verr, null), ct);
                    continue;
                }
            }
            switch (c.Type)
            {
                case "collect_inventory":
                    await _client.AckAsync(c.Id, ct);
                    await SendInventoryAsync(ct);
                    await _client.ResultAsync(c.Id, new CommandResult("succeeded", 0, "inventory sent", null), ct);
                    break;
                case "collect_events":
                    await _client.AckAsync(c.Id, ct);
                    try
                    {
                        await _telemetry.RunOnceAsync(_client, ct);
                        await _client.ResultAsync(c.Id, new CommandResult("succeeded", 0, "telemetry sent", null), ct);
                    }
                    catch (Exception ex)
                    {
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, ex.Message, null), ct);
                    }
                    break;
                case "collect_activity":
                    await _client.AckAsync(c.Id, ct);
                    try
                    {
                        await _activity.ForceCollectAsync(_client, ct);
                        await _client.ResultAsync(c.Id, new CommandResult("succeeded", 0, "activity sent", null), ct);
                    }
                    catch (Exception ex)
                    {
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, ex.Message, null), ct);
                    }
                    break;
                case "self_update":
                    await _client.AckAsync(c.Id, ct);
                    var (ok, msg) = await SelfUpdater.RunAsync(_client, c.Payload, _o, _log, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(ok ? "succeeded" : "failed", ok ? 0 : 1, msg, new Dictionary<string, object?> { ["agent_version"] = AgentInfo.Version }), ct);
                    break;
                case "wu_scan":
                    await _client.AckAsync(c.Id, ct);
                    var (scanOk, scanMsg, scanDet) = await WindowsUpdate.WuExecutor.ScanAsync(ct);
                    await _client.ResultAsync(c.Id, new CommandResult(scanOk ? "succeeded" : "failed", scanOk ? 0 : 1, scanMsg, scanDet), ct);
                    break;
                case "wu_install":
                    await _client.AckAsync(c.Id, ct);
                    var (instOk, instMsg, instDet) = await WindowsUpdate.WuExecutor.InstallAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(instOk ? "succeeded" : "failed", instOk ? 0 : 1, instMsg, instDet), ct);
                    break;
                case "nakivo_sync":
                    await _client.AckAsync(c.Id, ct);
                    var (nkOk, nkMsg, nkDet) = await Commands.NakivoSync.RunAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(nkOk ? "succeeded" : "failed", nkOk ? 0 : 1, nkMsg, nkDet), ct);
                    break;
                case "network_probe":
                    await _client.AckAsync(c.Id, ct);
                    var (netOk, netMsg, netDet) = await Network.NetworkProbe.RunAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(netOk ? "succeeded" : "failed", netOk ? 0 : 1, netMsg, netDet), ct);
                    break;
                case "network_check_run":
                    await _client.AckAsync(c.Id, ct);
                    var (chkOk, chkMsg, chkDet) = await Network.NetworkProbe.RunChecksAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(chkOk ? "succeeded" : "failed", chkOk ? 0 : 1, chkMsg, chkDet), ct);
                    break;
                case "deploy_msi":
                    await _client.AckAsync(c.Id, ct);
                    var (msiOk, msiMsg) = await Update.MsiDeployer.RunAsync(_client, c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(msiOk ? "succeeded" : "failed", msiOk ? 0 : 1, msiMsg, null), ct);
                    break;
                case "snmp_poll_interfaces":
                {
                    await _client.AckAsync(c.Id, ct);
                    var host = c.Payload.TryGetProperty("host", out var hprop) ? hprop.GetString() ?? "" : "";
                    var community = c.Payload.TryGetProperty("community", out var cp) ? cp.GetString() ?? "public" : "public";
                    var port = c.Payload.TryGetProperty("port", out var pp) ? pp.GetInt32() : 161;
                    if (string.IsNullOrWhiteSpace(host))
                    {
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, "snmp_poll_interfaces: host wymagany", null), ct);
                        break;
                    }
                    var (ifOk, ifaces) = await Network.NetworkProbe.PollInterfacesAsync(host, community, port, ct);
                    var det = new System.Collections.Generic.Dictionary<string, object?> { ["interfaces"] = ifaces, ["host"] = host };
                    await _client.ResultAsync(c.Id, new CommandResult(ifOk ? "succeeded" : "failed", ifOk ? 0 : 1,
                        ifOk ? $"Zebrano {ifaces.Count} interfejs(ów) z {host}" : $"Brak danych SNMP z {host}", det), ct);
                    break;
                }
                case "set_local_password":
                    await _client.AckAsync(c.Id, ct);
                    var (pwOk, pwMsg) = Inventory.LocalPasswordSetter.Apply(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(pwOk ? "succeeded" : "failed", pwOk ? 0 : 1, pwMsg, null), ct);
                    break;
                case "restart_service":
                    await _client.AckAsync(c.Id, ct);
                    var (rsOk, rsMsg) = Commands.CorrectiveActions.RestartService(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(rsOk ? "succeeded" : "failed", rsOk ? 0 : 1, rsMsg, null), ct);
                    break;
                case "service_control":
                    await _client.AckAsync(c.Id, ct);
                    var (scOk, scMsg) = Commands.CorrectiveActions.ControlService(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(scOk ? "succeeded" : "failed", scOk ? 0 : 1, scMsg, null), ct);
                    break;
                case "write_event_log":
                    await _client.AckAsync(c.Id, ct);
                    var (weOk, weMsg) = Commands.CorrectiveActions.WriteEventLog(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(weOk ? "succeeded" : "failed", weOk ? 0 : 1, weMsg, null), ct);
                    break;
                case "run_command":
                    await _client.AckAsync(c.Id, ct);
                    var (rcOk, rcMsg) = Commands.CorrectiveActions.RunCommand(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(rcOk ? "succeeded" : "failed", rcOk ? 0 : 1, rcMsg, null), ct);
                    break;
                case "uninstall_msi":
                    await _client.AckAsync(c.Id, ct);
                    var (umsOk, umsMsg) = Commands.UninstallMsi.Run(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(umsOk ? "succeeded" : "failed", umsOk ? 0 : 1, umsMsg, null), ct);
                    break;
                case "file_scan":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (fsOk, fsMsg, fsResults) = Commands.FileScan.Run(c.Payload);
                    var fsDet = new System.Collections.Generic.Dictionary<string, object?>
                    {
                        ["results"] = fsResults,
                        ["count"] = fsResults.Count,
                    };
                    await _client.ResultAsync(c.Id, new CommandResult(fsOk ? "succeeded" : "failed", fsOk ? 0 : 1, fsMsg, fsDet), ct);
                    break;
                }
                case "file_list":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (flOk, flMsg, flDet) = Commands.FileBrowser.List(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(flOk ? "succeeded" : "failed", flOk ? 0 : 1, flMsg, flDet), ct);
                    break;
                }
                case "file_get":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (fgOk, fgMsg) = await Commands.FileBrowser.GetAsync(_client, c.Payload, _log, ct).ConfigureAwait(false);
                    await _client.ResultAsync(c.Id, new CommandResult(fgOk ? "succeeded" : "failed", fgOk ? 0 : 1, fgMsg, null), ct);
                    break;
                }
                case "file_put":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (fpOk, fpMsg) = await Commands.FileBrowser.PutAsync(_client, c.Payload, _log, ct).ConfigureAwait(false);
                    await _client.ResultAsync(c.Id, new CommandResult(fpOk ? "succeeded" : "failed", fpOk ? 0 : 1, fpMsg, null), ct);
                    break;
                }
                case "winget_upgrade":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (wgOk, wgMsg) = Commands.WingetUpgrade.Run(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(wgOk ? "succeeded" : "failed", wgOk ? 0 : 1, wgMsg, null), ct);
                    break;
                }
                case "collect_winget":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (wiOk, wiMsg, wiDet) = Commands.WingetInventory.Run(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(wiOk ? "succeeded" : "failed", wiOk ? 0 : 1, wiMsg, wiDet), ct);
                    break;
                }
                case "process_list":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (plOk, plMsg, procs) = Commands.ProcessOps.List(c.Payload);
                    var plDet = new System.Collections.Generic.Dictionary<string, object?>
                    {
                        ["processes"] = procs,
                        ["count"] = procs.Count,
                    };
                    await _client.ResultAsync(c.Id, new CommandResult(plOk ? "succeeded" : "failed", plOk ? 0 : 1, plMsg, plDet), ct);
                    break;
                }
                case "process_kill":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (pkOk, pkMsg) = Commands.ProcessOps.Kill(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(pkOk ? "succeeded" : "failed", pkOk ? 0 : 1, pkMsg, null), ct);
                    break;
                }
                case "registry_read":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (rrOk, rrMsg, rrDet) = Commands.RegistryOps.Read(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(rrOk ? "succeeded" : "failed", rrOk ? 0 : 1, rrMsg, rrDet), ct);
                    break;
                }
                case "registry_write":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (rwOk, rwMsg) = Commands.RegistryOps.Write(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(rwOk ? "succeeded" : "failed", rwOk ? 0 : 1, rwMsg, null), ct);
                    break;
                }
                case "collect_exe_registry":
                {
                    await _client.AckAsync(c.Id, ct);
                    if (!OperatingSystem.IsWindows())
                    {
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, "collect_exe_registry is Windows-only", null), ct);
                        break;
                    }
                    var (erOk, erMsg, erDet) = Commands.ExeRegistryInventory.Run(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(erOk ? "succeeded" : "failed", erOk ? 0 : 1, erMsg, erDet), ct);
                    break;
                }
                case "file_distribute":
                {
                    await _client.AckAsync(c.Id, ct);
                    if (!OperatingSystem.IsWindows())
                    {
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, "file_distribute is Windows-only", null), ct);
                        break;
                    }
                    var (fdOk, fdMsg) = await Commands.FileDistribute.RunAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(fdOk ? "succeeded" : "failed", fdOk ? 0 : 1, fdMsg, null), ct);
                    break;
                }
                case "desktop_notify":
                {
                    // Show a tray balloon notification on behalf of the panel.
                    await _client.AckAsync(c.Id, ct);
                    var title = c.Payload.TryGetProperty("title", out var nt) ? nt.GetString() ?? "" : "Ar-Net";
                    var body = c.Payload.TryGetProperty("body", out var nb) ? nb.GetString() ?? "" : "";
                    var shown = TrayHub.ShowBalloon(title, body);
                    await _client.ResultAsync(c.Id, new CommandResult(shown ? "succeeded" : "failed", shown ? 0 : 1,
                        shown ? "balloon shown" : "tray not available", null), ct);
                    break;
                }
                case "hd_message":
                case "hd_im":
                {
                    await _client.AckAsync(c.Id, ct);
                    var text = c.Payload.TryGetProperty("text", out var tx) ? tx.GetString() ?? "" : "";
                    var bcastId = c.Payload.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? ""
                        : c.Payload.TryGetProperty("message_id", out var mid) ? mid.ToString() : "";
                    var requireAck = c.Payload.TryGetProperty("require_ack", out var ra) &&
                                     (ra.ValueKind == System.Text.Json.JsonValueKind.True);
                    var kind = c.Type == "hd_im" ? "hd_im" : "hd_message";
                    if (text.Length == 0 || !OperatingSystem.IsWindows())
                    {
                        var failMsg = text.Length == 0 ? "empty text" : "tray not available";
                        await _client.ResultAsync(c.Id, new CommandResult("failed", 1, failMsg, null), ct);
                        break;
                    }
                    string hdMsg;
                    if (!TrayHub.ShowTray)
                    {
                        // Tray hidden by activity policy — accept without publishing to the pipe.
                        hdMsg = kind + " accepted (tray hidden by policy)";
                    }
                    else
                    {
                        TrayHub.Publish(kind, text, bcastId, requireAck);
                        hdMsg = kind + " delivered";
                    }
                    await _client.ResultAsync(c.Id, new CommandResult("succeeded", 0, hdMsg, null), ct);
                    break;
                }
                case "usb_temp_unblock":
                {
                    await _client.AckAsync(c.Id, ct);
                    // Heartbeat merges temp_unblocks into usb_policy; this command is an audit/notify kick.
                    var reason = c.Payload.TryGetProperty("reason", out var ur) ? ur.GetString() ?? "" : "";
                    TrayHub.Publish("dataguard",
                        string.IsNullOrWhiteSpace(reason)
                            ? "DataGuard: tymczasowe odblokowanie USB aktywne."
                            : "DataGuard: " + reason);
                    await _client.ResultAsync(c.Id, new CommandResult("succeeded", 0, "usb_temp_unblock noted", null), ct);
                    break;
                }
                case "remote_control":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (remOk, remMsg) = await Remote.RemoteControl.RunAsync(_client, c.Payload, _log, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(remOk ? "succeeded" : "failed", remOk ? 0 : 1, remMsg, null), ct);
                    break;
                }
                case "wake_on_lan":
                {
                    await _client.AckAsync(c.Id, ct);
                    await _client.ResultAsync(c.Id, new CommandResult("failed", 1,
                        "wake_on_lan is panel-side only (use panel Wake API; agent does not send magic packets)", null), ct);
                    break;
                }
                case "apply_dataguard_acls":
                {
                    // Apply DataGuard device class block flags from policy payload.
                    await _client.AckAsync(c.Id, ct);
                    var (dgOk, dgMsg) = DataGuard.DeviceClassBlocker.Apply(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(dgOk ? "succeeded" : "failed", dgOk ? 0 : 1, dgMsg, null), ct);
                    break;
                }
                case "collect_gpresult":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (gpOk, gpMsg, gpDet) = await Commands.GpResultCollector.CollectAsync(c.Payload, ct);
                    await _client.ResultAsync(c.Id, new CommandResult(gpOk ? "succeeded" : "failed", gpOk ? 0 : 1, gpMsg, gpDet), ct);
                    break;
                }
                case "apply_local_policy":
                {
                    await _client.AckAsync(c.Id, ct);
                    var (lpOk, lpMsg, lpDet) = Commands.LocalPolicyApplier.Apply(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(lpOk ? "succeeded" : "failed", lpOk ? 0 : 1, lpMsg, lpDet), ct);
                    break;
                }
                case "run_script":
                    await _client.AckAsync(c.Id, ct);
                    var (rscriptOk, rscriptMsg) = Commands.CorrectiveActions.RunScript(c.Payload);
                    await _client.ResultAsync(c.Id, new CommandResult(rscriptOk ? "succeeded" : "failed", rscriptOk ? 0 : 1, rscriptMsg, null), ct);
                    break;
                case "reboot_host":
                    await _client.AckAsync(c.Id, ct);
                    var (rbOk, rbMsg) = Commands.CorrectiveActions.PowerHost(c.Payload, reboot: true);
                    await _client.ResultAsync(c.Id, new CommandResult(rbOk ? "succeeded" : "failed", rbOk ? 0 : 1, rbMsg, null), ct);
                    break;
                case "shutdown_host":
                    await _client.AckAsync(c.Id, ct);
                    var (sdOk, sdMsg) = Commands.CorrectiveActions.PowerHost(c.Payload, reboot: false);
                    await _client.ResultAsync(c.Id, new CommandResult(sdOk ? "succeeded" : "failed", sdOk ? 0 : 1, sdMsg, null), ct);
                    break;
                case "remote_desktop":
                    await _client.AckAsync(c.Id, ct);
                    // Run in background so heartbeat continues; command result when session ends.
                    // The session owns its own client: the main loop calls ResetClient() on any transient
                    // error, which would dispose a shared client under a live session and freeze the stream.
                    var remoteClient = CreateClient();
                    var remotePayload = c.Payload;
                    var remoteId = c.Id;
                    _ = Task.Run(async () =>
                    {
                        using (remoteClient)
                        {
                            try
                            {
                                var (rdOk, rdMsg) = await Remote.DesktopSession.RunAsync(remoteClient, remotePayload, _log, ct);
                                await remoteClient.ResultAsync(remoteId, new CommandResult(rdOk ? "succeeded" : "failed", rdOk ? 0 : 1, rdMsg, null), CancellationToken.None);
                            }
                            catch (Exception ex)
                            {
                                _log.LogError(ex, "remote_desktop failed");
                                try { await remoteClient.ResultAsync(remoteId, new CommandResult("failed", 1, ex.Message, null), CancellationToken.None); } catch { /* ignore */ }
                            }
                        }
                    }, ct);
                    break;
                default:
                    _log.LogWarning("Komenda {Type} nieobsługiwana w agencie {Version}.", c.Type, AgentInfo.Version);
                    await _client.ResultAsync(c.Id, new CommandResult("failed", 2, $"unsupported command type '{c.Type}' in agent {AgentInfo.Version}", null), ct);
                    break;
            }
        }
    }

    private async Task FlushHelpdeskBroadcastAcksAsync(CancellationToken ct)
    {
        if (_client == null || !OperatingSystem.IsWindows()) return;
        while (TrayAckStore.PendingAcks.TryDequeue(out var entry))
        {
            if (string.IsNullOrWhiteSpace(entry.BroadcastId)) continue;
            try { await _client.HelpdeskBroadcastAckAsync(entry.BroadcastId, entry.WindowsAccount, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            { _log.LogDebug(ex, "Helpdesk broadcast ack failed for {Id}", entry.BroadcastId); }
        }
    }

    private async Task RenewAsync(CancellationToken ct)
    {
        _log.LogInformation("Odnawiam certyfikat agenta (wygasa {NotAfter:u}).", _state.CertNotAfter);
        var pending = _certs.CreateKeyAndCsr(InventoryCollector.Hostname());
        RenewResponse r;
        try { r = await _client!.RenewAsync(new RenewRequest(pending.CsrPem), ct); }
        catch { _certs.Remove(null, pending.KeyName); throw; }
        var thumb = _certs.Install(pending, r.CertPem, r.CaChainPem);
        var old = (_state.CertThumbprint, _state.KeyName);
        _state.CertThumbprint = thumb; _state.KeyName = pending.KeyName; _state.CertSerial = r.CertSerial; _state.CertNotAfter = r.CertNotAfter;
        _states.Save(_state);
        ResetClient();
        _certs.Remove(old.CertThumbprint, old.KeyName);
        _log.LogInformation("Certyfikat odnowiony, ważny do {NotAfter:u}.", r.CertNotAfter);
    }
}
