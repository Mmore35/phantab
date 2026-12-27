// The control center only displays approved status fields. Password prompts belong
// to the owner's existing interactive Bitwarden command, never this GUI.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public static partial class Bundle
{
    static string ProgramPath { get { return Path.Combine(Runtime, @"bin\phantab.exe"); } }

    static string RunLocal(string args, int seconds, bool verify = false)
    {
        var start = new ProcessStartInfo(ProgramPath, args) {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
            RedirectStandardError = true, RedirectStandardInput = true, WorkingDirectory = Runtime
        };
        start.EnvironmentVariables["PHANTAB_RUNTIME"] = Runtime;
        using (var process = Process.Start(start))
        {
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(seconds * 1000))
            {
                // Never interrupt an install or update transaction.
                if (verify) process.Kill();
                throw new InvalidOperationException("The operation is taking longer than expected. Refresh later.");
            }
            if (process.ExitCode != 0 || !Task.WaitAll(new Task[] { output, errors }, 3000))
                throw new InvalidOperationException("The local command did not finish successfully.");
            if (verify && !String.IsNullOrWhiteSpace(errors.Result))
                throw new InvalidOperationException("Check the installation using the Windows repair guide.");
            return output.Result;
        }
    }

    // Longer than a client's wait for the service it starts (`runtime::START_WITHIN`, 25 s), so a
    // service that cannot start is reported as one, not as slow. A `doctor` caught in a handover can
    // wait longer (`runtime::HANDOVER_RETRY_FOR` and then the start, about 56 s) and reads as slow.
    public static string Doctor() { return RunLocal("doctor", 35, true); }

    public static string Activity(string report)
    {
        var info = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(report);
        object version, count;
        string build = info.TryGetValue("version", out version) && version is string &&
            Regex.IsMatch((string)version, @"\A[0-9]+\.[0-9]+\.[0-9]+\z") ? (string)version : "unknown";
        return "Service " + build + "    ·    Agent pages: " +
            (info.TryGetValue("agentPages", out count) && count is int ? count.ToString() : "unknown");
    }

    public static string Permissions()
    {
        var config = Read(Path.Combine(Runtime, "config.json"));
        object value;
        string mode = !config.TryGetValue("guardrails", out value) ? "parity" :
            (Equals(value, "full") || Equals(value, "light") || Equals(value, "parity")) ? value.ToString() : "custom";
        bool dev = config.TryGetValue("devTools", out value) && Equals(value, true);
        return "Guardrails: " + mode + "    ·    Developer tools: " + (dev ? "on" : "off");
    }

    public static string VaultState(string report)
    {
        var data = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(report);
        var providers = (IList)data["providers"];
        foreach (Dictionary<string, object> provider in providers)
        {
            if (!Equals(provider["source"], "bitwarden")) continue;
            if (Equals(provider["pin"], "changed")) return "Bitwarden changed. Review it before reconnecting.";
            if (Equals(provider["pin"], "ok") && Equals(provider["lock"], "unlocked")) return "Bitwarden is unlocked";
            if (Equals(provider["pin"], "not-connected")) return "Bitwarden is ready to connect";
            if (Equals(provider["lock"], "locked")) return "Bitwarden is locked";
            return "Bitwarden needs attention";
        }
        return providers.Count == 0 ? "No password manager configured" : "Custom provider configured";
    }

    public static string VaultStatus() { return VaultState(RunLocal("vaults status", 30)); }

    // Quote a single argv entry for CreateProcess. No shell or command interpreter.
    static string Quote(string text)
    {
        return "\"" + Regex.Replace(text, @"(\\*)(""|$)", m =>
            m.Groups[1].Value + m.Groups[1].Value + (m.Groups[2].Value.Length == 0 ? "" : "\\\"")) + "\"";
    }

    public static void AddBitwarden(string file, string testKey)
    {
        var config = Read(Path.Combine(Runtime, "config.json"));
        if (config.ContainsKey("signInProvider") || config.ContainsKey("signInProviders"))
            throw new InvalidOperationException("Use the provider guide to keep your current configuration.");
        if (!Path.GetFileName(file).Equals("bw.exe", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(file) || !Clients().StartsWith("Claude Code", StringComparison.Ordinal))
            throw new InvalidOperationException("Choose the standalone bw.exe on a standard Setup installation.");
        var entry = new { name = "default", source = "bitwarden", bitwarden = new { bw = Path.GetFullPath(file) } };
        string json = new JavaScriptSerializer().Serialize(entry);
        string claude = Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), ".claude.json");
        RunLocal("install --claude-config " + Quote(claude) + " --add-sign-in-provider " + Quote(json)
            + (testKey == null ? "" : " --native-host-key " + Quote(testKey)), 60);
    }

    public static int ConnectVault()
    {
        var start = new ProcessStartInfo(ProgramPath, "bitwarden connect") {
            UseShellExecute = false, WorkingDirectory = Runtime
        };
        start.EnvironmentVariables["PHANTAB_RUNTIME"] = Runtime;
        using (var process = Process.Start(start))
        {
            process.WaitForExit();
            return process.ExitCode;
        }
    }

    public static string Update()
    {
        var result = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(RunLocal("update", 300));
        switch (result["state"] as string)
        {
            case "current": return "Phantab is up to date.";
            case "updated": return "Update installed. Restart your agent to load the new tools.";
            case "pending": return "Update pending. Finish active tasks and run Update again.";
            case "skipped": return "Update skipped. Check for another update in progress.";
            default: return "Update did not complete. Check the Windows guide.";
        }
    }
}

public sealed partial class Setup
{
    void Section(string title)
    {
        while (page.Controls.Count > 0) page.Controls[0].Dispose();
        LabelAt("PHANTAB    /    CONTROL CENTER", 24, 24, 10, true);
        LabelAt(title, 52, 48, 21, true);
    }

    async void Dashboard()
    {
        if (busy) return;
        busy = true;
        Section("Checking Phantab…");
        string status = "Couldn’t verify the service. Check Chrome and the installed files.";
        string activity = "Service unavailable", permissions = "", clients = "";
        try
        {
            clients = Bundle.Clients();
            permissions = Bundle.Permissions();
            string report = await Task.Run(Bundle.Doctor);
            activity = Bundle.Activity(report);
            status = Bundle.Connection(report, Bundle.ExistingProfile(), Bundle.Store()) ?? "Connected to Chrome";
        }
        catch (Exception) { /* A failed diagnostic must still leave access to repair steps. */ }
        finally { busy = false; }
        Section("Your browser");
        LabelAt(status, 104, 54, 11, true);
        LabelAt("Profile: " + selected, 158, 30);
        LabelAt("Configured: " + (clients.Length == 0 ? "No standard agent entry found" : clients), 190, 30);
        LabelAt(activity, 222, 30);
        LabelAt(permissions, 254, 30);
        ActionAt("Chrome steps", 36, 298, 165, Chrome);
        ActionAt("First task", 211, 298, 165, FirstTask);
        ActionAt("Refresh", 386, 298, 204, Dashboard);
        ActionAt("Update Phantab", 36, 356, 210, UpdateApp);
        ActionAt("Password managers", 256, 356, 334, Vault, true);
    }

    async void UpdateApp()
    {
        if (MessageBox.Show(this, "Install the latest verified release? This needs the GitHub CLI signed in. Keep Setup open until it finishes.",
            "Update Phantab", MessageBoxButtons.OKCancel) != DialogResult.OK) return;
        busy = true;
        Section("Checking for updates…");
        try { MessageBox.Show(this, await Task.Run(Bundle.Update), "Phantab"); }
        catch (Exception) { MessageBox.Show(this, "Check your GitHub CLI sign-in and the Windows update guide. Refresh before retrying."); }
        finally { busy = false; Dashboard(); }
    }

    async void Vault()
    {
        busy = true;
        Section("Checking password managers…");
        string state;
        try { state = await Task.Run(Bundle.VaultStatus); }
        catch (Exception) { state = "Couldn’t verify password managers"; }
        finally { busy = false; }
        Section("Password managers");
        LabelAt(state, 110, 48, 12, true);
        LabelAt("Optional. Use the official standalone Bitwarden CLI. Connecting lets configured agents ask Phantab to fill matching saved logins. Only connect agents you trust.", 158, 90);
        LabelAt("Sign in only in the separate console. Restart the service when idle after adding a provider.", 236, 64);
        if (state == "No password manager configured")
            ActionAt("Get Bitwarden CLI", 36, 302, 282, () => Process.Start("https://bitwarden.com/help/cli/"));
        ActionAt("Back", 36, 356, 105, Dashboard);
        ActionAt("Provider guide", 151, 356, 167, () => Process.Start("https://github.com/Mmore35/phantab/blob/main/docs/VAULTS.md"));
        if (state == "No password manager configured")
            ActionAt("Choose bw.exe", 328, 356, 262, PickVault, true);
        else if (state == "Bitwarden is ready to connect" || state == "Bitwarden is locked")
            ActionAt("Connect Bitwarden", 328, 356, 262, ConnectVault, true);
        else ActionAt("Refresh", 328, 356, 262, Vault);
    }

    async void PickVault()
    {
        using (var picker = new OpenFileDialog { Filter = "Bitwarden CLI|bw.exe", CheckFileExists = true })
        {
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            string path = picker.FileName;
            if (MessageBox.Show(this, "Configure Bitwarden using this file?\n" + path +
                "\nThis refreshes the Claude Code registration. You’ll confirm access separately.",
                "Configure Bitwarden", MessageBoxButtons.OKCancel) != DialogResult.OK) return;
            busy = true;
            Section("Configuring Bitwarden…");
            try { await Task.Run(() => Bundle.AddBitwarden(path, null)); }
            catch (Exception) { MessageBox.Show(this, "Could not add Bitwarden. Check the standalone CLI path and the provider guide."); }
            finally { busy = false; Vault(); }
        }
    }

    async void ConnectVault()
    {
        busy = true;
        Section("Finish in the console");
        LabelAt("Check the program path before you confirm. Close the console to cancel.", 116, 80);
        try
        {
            if (await Task.Run(Bundle.ConnectVault) != 0)
                MessageBox.Show(this, "Connection didn’t finish. Check the CLI installation before retrying.");
        }
        catch (Exception) { MessageBox.Show(this, "Could not open the local Bitwarden command."); }
        finally { busy = false; Vault(); }
    }
}
