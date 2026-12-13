// Windows first install. The embedded bundle owns all persistent changes.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public static class Bundle
{
    public static string Local { get { return Environment.GetEnvironmentVariable("LOCALAPPDATA"); } }
    public static string Runtime { get { return Path.Combine(Local, "phantab"); } }

    static Dictionary<string, object> Read(string file)
    {
        return new JavaScriptSerializer { MaxJsonLength = 32000000 }
            .Deserialize<Dictionary<string, object>>(File.ReadAllText(file));
    }

    public static Dictionary<string, string> Profiles()
    {
        var result = new Dictionary<string, string>();
        string root = Path.Combine(Local, @"Google\Chrome\User Data");
        string state = Path.Combine(root, "Local State");
        if (!File.Exists(state)) return result;
        var profile = (Dictionary<string, object>)Read(state)["profile"];
        var cache = (Dictionary<string, object>)profile["info_cache"];
        foreach (var pair in cache)
        {
            if (!Regex.IsMatch(pair.Key, @"\A(Default|Profile [0-9]+)\z") ||
                !File.Exists(Path.Combine(root, pair.Key, "Preferences"))) continue;
            object name;
            var info = (Dictionary<string, object>)pair.Value;
            result.Add(pair.Key, info.TryGetValue("name", out name) && name is string
                ? name + "  (" + pair.Key + ")" : pair.Key);
        }
        return result;
    }

    public static string ExistingProfile()
    {
        string config = Path.Combine(Runtime, "config.json");
        if (!File.Exists(config)) return null;
        return (string)Read(config)["profileDirectory"];
    }

    // Report only the fields needed for setup. Doctor can include other local details.
    public static string Connection(string report, string expected)
    {
        var state = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(report);
        object value;
        if (!state.TryGetValue("profile", out value) || !Equals(value, expected))
            return "The service uses another profile. Reopen Setup after restarting the Phantab service.";
        if (state.ContainsKey("staleBridge"))
            return "The bridge is out of date. Reload Phantab at chrome://extensions and check again.";
        if (!state.TryGetValue("connected", out value) || !Equals(value, true))
            return "Open the chosen Chrome profile, enable Phantab at chrome://extensions and check again.";
        if (!state.TryGetValue("profileVerified", out value) || !Equals(value, true))
            return "Chrome responded. Check that you loaded the folder shown in Setup in the chosen profile.";
        return null;
    }

    public static string Clients()
    {
        string home = Environment.GetEnvironmentVariable("USERPROFILE");
        string exe = Path.Combine(Runtime, @"bin\phantab.exe");
        var found = new List<string>();
        try
        {
            var servers = (Dictionary<string, object>)Read(Path.Combine(home, ".claude.json"))["mcpServers"];
            var entry = (Dictionary<string, object>)servers["phantab"];
            var args = entry["args"] as System.Collections.IList;
            if (Equals(entry["command"], exe) && args != null && args.Count == 1 && Equals(args[0], "mcp"))
                found.Add("Claude Code");
        }
        catch (Exception) { /* Missing or unreadable settings do not confirm a client. */ }
        try
        {
            // Match only the block install writes. Custom entries need a manual tool check.
            string text = File.ReadAllText(Path.Combine(home, @".codex\config.toml")).Replace("\r\n", "\n");
            string block = "[mcp_servers.\"phantab\"]\ncommand = \"" + exe.Replace("\\", "\\\\") +
                "\"\nargs = [\"mcp\"]\n";
            if (("\n" + text + "\n").Contains("\n" + block)) found.Add("Codex");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return string.Join(" and ", found);
    }

    public static string Diagnose()
    {
        var start = new ProcessStartInfo(Path.Combine(Runtime, @"bin\phantab.exe"), "doctor") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            RedirectStandardError = true, WorkingDirectory = Runtime
        };
        start.EnvironmentVariables["PHANTAB_RUNTIME"] = Runtime;
        using (var process = Process.Start(start))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            // Longer than a client's wait for the service it starts (`runtime::START_WITHIN`, 25 s), so
            // a service that cannot start is reported as one, not as slow. A `doctor` caught in a handover
            // can wait longer (`runtime::HANDOVER_RETRY_FOR` and then the start, about 56 s) and reads as slow.
            if (!process.WaitForExit(35000))
            {
                process.Kill();
                return "The service took too long. Wait a moment and check again.";
            }
            if (process.ExitCode != 0)
                return "The local service did not respond. Restart your agent and check again.";
            if (!String.IsNullOrWhiteSpace(errors.Result))
                return "Phantab could not verify the installation. Check the Windows repair instructions before continuing.";
            return Connection(output.Result, ExistingProfile());
        }
    }

    public static void Install(string profile, string testKey)
    {
        if (!Profiles().ContainsKey(profile) || ExistingProfile() != null)
            throw new InvalidOperationException("Your setup changed. Reopen Phantab Setup to refresh it.");
        string temp = Path.Combine(Path.GetTempPath(), "phantab-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("bundle"))
            using (var zip = new ZipArchive(stream)) zip.ExtractToDirectory(temp);
            string folder = Path.Combine(temp, "phantab-windows-x64");
            var start = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                WorkingDirectory = folder,
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\\install.ps1 -ChromeProfile \"" +
                    profile + "\"" + (testKey == null ? "" : " -NativeHostKey \"" + testKey + "\""),
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true
            };
            using (var child = Process.Start(start))
            {
                child.StandardInput.Close();
                var errors = child.StandardError.ReadToEndAsync();
                string output = child.StandardOutput.ReadToEnd();
                child.WaitForExit();
                if (child.ExitCode != 0)
                    throw new InvalidOperationException((output + Environment.NewLine + errors.Result).Trim());
            }
        }
        finally
        {
            try { Directory.Delete(temp, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}

public sealed class Setup : Form
{
    readonly Color ink = Color.FromArgb(0, 54, 47);
    readonly Color mint = Color.FromArgb(141, 236, 167);
    readonly Panel page = new Panel();
    string selected;
    bool busy;

    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new Setup());
    }

    public Setup()
    {
        Text = "Phantab Setup";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        Font = new Font("Segoe UI", 11);
        ClientSize = new Size(626, 510);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        BackColor = Color.White;
        ForeColor = ink;
        var header = new Panel { Dock = DockStyle.Top, Height = 76, BackColor = ink };
        var logo = new PictureBox { Left = 30, Top = 10, Width = 56, Height = 56,
            SizeMode = PictureBoxSizeMode.Zoom,
            Image = Image.FromStream(Assembly.GetExecutingAssembly().GetManifestResourceStream("logo")) };
        header.Controls.Add(logo);
        header.Controls.Add(new Label { Text = "phantab", Left = 94, Top = 18, AutoSize = true,
            ForeColor = Color.White, Font = new Font("Segoe UI", 19, FontStyle.Bold) });
        page.Dock = DockStyle.Fill;
        Controls.Add(page);
        Controls.Add(header);
        FormClosing += (s, e) => e.Cancel = busy;
        Shown += (s, e) => Start();
    }

    void LabelAt(string text, int y, int height, float size = 11, bool bold = false)
    {
        page.Controls.Add(new Label { Text = text, Left = 36, Top = y, Width = 554, Height = height,
            UseMnemonic = false, Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular) });
    }

    void Heading(int step, string title)
    {
        while (page.Controls.Count > 0) page.Controls[0].Dispose();
        LabelAt("STEP " + step + " OF 3     /     " + new [] {"INSTALL", "CHROME", "FIRST TASK"}[step-1], 25, 24, 10, true);
        LabelAt(title, 56, 48, 21, true);
    }

    Button ActionAt(string text, int x, int y, int width, Action action, bool primary = false)
    {
        var button = new Button { Text = text, Left = x, Top = y, Width = width, Height = 44,
            BackColor = primary ? mint : Color.White, FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 10, FontStyle.Bold), Cursor = Cursors.Hand };
        button.FlatAppearance.BorderColor = primary ? mint : Color.LightGray;
        button.Click += (s, e) => action();
        page.Controls.Add(button);
        return button;
    }

    void Start()
    {
        Heading(1, "Choose your Chrome profile");
        try
        {
            var profiles = Bundle.Profiles();
            string existing = Bundle.ExistingProfile();
            if (existing != null)
            {
                if (!profiles.TryGetValue(existing, out selected) ||
                    !File.Exists(Path.Combine(Bundle.Runtime, @"extension\manifest.json")) ||
                    !File.Exists(Path.Combine(Bundle.Runtime, @"bin\phantab.exe")))
                    throw new Exception("An existing installation needs attention. Check the installation guide before reinstalling.");
                Chrome();
                return;
            }
            if (profiles.Count == 0)
                throw new Exception("Open Chrome and create or open a profile on this PC, then try again.");
            LabelAt("Your agent can act as you on sites signed in to this profile. Only load the extension in profiles you want agents to use.", 110, 66);
            var list = new ComboBox { Left = 36, Top = 184, Width = 554, DropDownStyle = ComboBoxStyle.DropDownList };
            page.Controls.Add(list);
            var keys = new List<string>(profiles.Keys);
            foreach (string key in keys) list.Items.Add(profiles[key]);
            bool codex = File.Exists(Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), @".codex\config.toml"));
            LabelAt("Setup installs Phantab for this Windows user, registers the Chrome bridge and configures Claude Code" +
                (codex ? " and Codex." : ". To include Codex, create its config.toml first and reopen setup.") +
                " You’ll add the extension in Chrome next.", 240, 98);
            var install = ActionAt("Install Phantab", 377, 357, 213, async () => {
                string key = keys[list.SelectedIndex];
                selected = profiles[key];
                busy = true;
                Heading(1, "Installing Phantab…");
                LabelAt("Checking files and connecting your apps. Keep this window open.", 120, 70);
                try { await Task.Run(() => Bundle.Install(key, null)); Chrome(); }
                catch (Exception ex) { Failure(ex.Message); }
                finally { busy = false; }
            }, true);
            install.Enabled = false;
            list.SelectedIndexChanged += (s, e) => install.Enabled = list.SelectedIndex >= 0;
            if (keys.Count == 1) list.SelectedIndex = 0;
        }
        catch (Exception ex) { Failure(ex.Message); }
    }

    void Failure(string reason)
    {
        Heading(1, "Setup couldn’t finish");
        page.Controls.Add(new TextBox { ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical,
            Text = reason, Left = 36, Top = 116, Width = 554, Height = 210 });
        ActionAt("Try again", 377, 357, 213, Start, true);
    }

    void CopyRow(string value, int y)
    {
        var field = new TextBox { Text = value, ReadOnly = true, Left = 36, Top = y + 7, Width = 435 };
        page.Controls.Add(field);
        Button copy = null;
        copy = ActionAt("Copy", 485, y, 105, () => {
            try { Clipboard.SetText(value); copy.Text = "Copied"; }
            catch (System.Runtime.InteropServices.ExternalException) { field.SelectAll(); field.Focus(); }
        });
    }

    void Chrome()
    {
        Heading(2, "Add the Chrome extension");
        LabelAt("1. In " + selected + ", paste this into the address bar and press Enter.", 108, 48);
        CopyRow("chrome://extensions", 159);
        LabelAt("2. Turn on Developer mode, then choose Load unpacked. Paste this folder into the folder box and click Select Folder.", 220, 54);
        CopyRow(Path.Combine(Bundle.Runtime, "extension"), 278);
        ActionAt("Check connection", 340, 357, 250, CheckConnection, true);
    }

    async void CheckConnection()
    {
        busy = true;
        Heading(2, "Checking your connection…");
        LabelAt("Checking the local service, Chrome profile and agent settings.", 110, 66);
        string issue;
        string clients;
        try
        {
            issue = await Task.Run(Bundle.Diagnose);
            clients = Bundle.Clients();
        }
        catch (Exception)
        {
            issue = "Setup couldn’t read local status. Check your installation and try again.";
            clients = "";
        }
        finally { busy = false; }
        Heading(2, issue == null ? "Chrome is connected" : "Check your connection");
        LabelAt(issue ?? "Phantab verified the Chrome bridge in " + selected + ".", 112, 78);
        LabelAt(clients.Length == 0 ? "No standard agent entry found" : "Settings found for " + clients, 199, 54, 12, true);
        LabelAt(clients.Length == 0 ? "Check your agent’s MCP settings for Phantab. If you use custom settings, try the first task to test them." :
            "Restart your agent to load its settings. The first task tests whether it can use Phantab.", 250, 85);
        ActionAt("Chrome steps", 36, 357, 150, Chrome);
        ActionAt("Check again", 198, 357, 150, CheckConnection);
        ActionAt("Try first task", 360, 357, 230, FirstTask, issue == null);
    }

    void FirstTask()
    {
        Heading(3, "Try your first task");
        LabelAt("Quit and reopen your configured agent. Start a new chat and send this request.", 110, 54);
        CopyRow("Use Phantab to open example.com and read the title.", 170);
        LabelAt("Look for “Example Domain” and a Phantab tool call.", 234, 46, 11, true);
        LabelAt("No tool? Restart your agent and check its MCP settings. If Chrome didn’t connect, check that the extension is enabled in the chosen profile.", 279, 72);
        ActionAt("Recheck setup", 36, 357, 170, CheckConnection);
        ActionAt("It worked", 377, 357, 213, Ready, true);
    }

    void Ready()
    {
        Heading(3, "What would you like to try?");
        LabelAt("Open a public article or product page. Replace [URL] with its address in one of these requests.", 110, 56);
        LabelAt("Understand an article", 172, 26, 11, true);
        CopyRow("Use Phantab to summarize [URL] and cite key quotes.", 201);
        LabelAt("Research a purchase", 258, 26, 11, true);
        CopyRow("Use Phantab to find the return policy for [URL].", 287);
        ActionAt("Close setup", 377, 357, 213, Close, true);
    }
}
