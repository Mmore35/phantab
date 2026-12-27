// Windows first install. The embedded bundle owns all persistent changes.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public static partial class Bundle
{
    public static string Local { get { return Environment.GetEnvironmentVariable("LOCALAPPDATA"); } }
    public static string Runtime { get { return Path.Combine(Local, "phantab"); } }

    public const string StorePage = "https://chromewebstore.google.com/detail/pfkhlgghhmahofkhjapdddkjjbfadlak";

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
        // Match actual children so a custom --profile-directory is allowed but
        // a cache key cannot supply a path to another folder.
        var folders = Directory.GetDirectories(root).Select(Path.GetFileName).ToArray();
        foreach (var pair in cache)
        {
            // The installer saves the spelling on disk. Check the cache spelling
            // too, since Windows also supports case-sensitive directories.
            string folder = folders.Contains(pair.Key) ? pair.Key :
                folders.FirstOrDefault(f => f.Equals(pair.Key, StringComparison.OrdinalIgnoreCase));
            if (folder == null || pair.Key.Any(char.IsControl) ||
                pair.Key.Equals("Guest Profile", StringComparison.OrdinalIgnoreCase) ||
                pair.Key.Equals("System Profile", StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(Path.Combine(root, pair.Key, "Preferences"))) continue;
            object name;
            var info = (Dictionary<string, object>)pair.Value;
            result[folder] = info.TryGetValue("name", out name) && name is string
                ? name + "  (" + folder + ")" : folder;
        }
        return result;
    }

    public static string ExistingProfile()
    {
        string config = Path.Combine(Runtime, "config.json");
        if (!File.Exists(config)) return null;
        return (string)Read(config)["profileDirectory"];
    }

    // The bridge this installation accepts: the Store's, or the folder loaded by hand (also when unset).
    public static bool Store()
    {
        object value;
        return Read(Path.Combine(Runtime, "config.json")).TryGetValue("storeBridge", out value) && Equals(value, true);
    }

    // A link given to chrome.exe opens in the named profile, also when Chrome is already running.
    public static ProcessStartInfo StoreLink()
    {
        var config = Read(Path.Combine(Runtime, "config.json"));
        return new ProcessStartInfo((string)config["chromeExecutable"],
            Quote("--profile-directory=" + config["profileDirectory"]) + " " + StorePage) { UseShellExecute = false };
    }

    // Report only the fields needed for setup. Doctor can include other local details.
    public static string Connection(string report, string expected, bool store)
    {
        var state = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(report);
        object value;
        if (!state.TryGetValue("profile", out value) || !Equals(value, expected))
            return "The service uses another profile. Reopen Setup after restarting the Phantab service.";
        if (state.ContainsKey("staleBridge"))
            return store ? "Chrome runs a different version of the extension. Update Phantab and check again." :
                "The bridge is out of date. Reload Phantab at chrome://extensions and check again.";
        if (!state.TryGetValue("connected", out value) || !Equals(value, true))
            return store ? "Open the chosen Chrome profile, add Phantab from the Chrome Web Store and check again." :
                "Open the chosen Chrome profile, enable Phantab at chrome://extensions and check again.";
        if (!state.TryGetValue("profileVerified", out value) || !Equals(value, true))
            return store ? "Chrome responded, but not from the chosen profile. Add Phantab there and check again." :
                "Chrome responded. Check that you loaded the folder shown in Setup in the chosen profile.";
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

    public static string Diagnose() { return Connection(Doctor(), ExistingProfile(), Store()); }

    public static void Install(string profile, bool several, string testKey)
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
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\\install.ps1 -ChromeProfile:" +
                    Quote(profile) + (several ? " -BridgeSource unpacked" : "") + (testKey == null ? "" : " -NativeHostKey \"" + testKey + "\""),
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

public sealed partial class Setup : Form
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
                Dashboard();
                return;
            }
            if (profiles.Count == 0)
                throw new Exception("Open Chrome and create or open a profile on this PC, then try again.");
            LabelAt("Your agent can act as you on sites signed in to this profile. Only add the extension in profiles you want agents to use.", 110, 66);
            var list = new ComboBox { Left = 36, Top = 184, Width = 554, DropDownStyle = ComboBoxStyle.DropDownList };
            page.Controls.Add(list);
            var keys = new List<string>(profiles.Keys);
            foreach (string key in keys) list.Items.Add(profiles[key]);
            bool codex = File.Exists(Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), @".codex\config.toml"));
            LabelAt("Setup installs Phantab for this Windows user, registers the Chrome bridge and configures Claude Code" +
                (codex ? " and Codex." : ". To include Codex, create its config.toml first and reopen setup.") +
                " You’ll add the extension in Chrome next.", 240, 98);
            var several = new CheckBox { Text = "I use several Chrome profiles", Left = 36, Top = 357, Width = 330,
                Height = 44, Font = new Font("Segoe UI", 10) };
            page.Controls.Add(several);
            var install = ActionAt("Install Phantab", 377, 357, 213, async () => {
                string key = keys[list.SelectedIndex];
                selected = profiles[key];
                bool unpacked = several.Checked;
                busy = true;
                Heading(1, "Installing Phantab…");
                LabelAt("Checking files and connecting your apps. Keep this window open.", 120, 70);
                try { await Task.Run(() => Bundle.Install(key, unpacked, null)); Chrome(); }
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
        if (Bundle.Store())
        {
            LabelAt("1. Open the Chrome Web Store in " + selected + ".", 108, 40);
            ActionAt("Open the Chrome Web Store", 36, 152, 300, OpenStore, true);
            LabelAt("2. Click Add to Chrome, then Add extension. Come back here and check the connection.", 220, 54);
            CopyRow(Bundle.StorePage, 278);
            ActionAt("Control center", 36, 357, 210, Dashboard);
            ActionAt("Check connection", 340, 357, 250, CheckConnection);
            return;
        }
        LabelAt("1. In " + selected + ", paste this into the address bar and press Enter.", 108, 48);
        CopyRow("chrome://extensions", 159);
        LabelAt("2. Turn on Developer mode, then choose Load unpacked. Paste this folder into the folder box and click Select Folder.", 220, 54);
        CopyRow(Path.Combine(Bundle.Runtime, "extension"), 278);
        ActionAt("Control center", 36, 357, 210, Dashboard);
        ActionAt("Check connection", 340, 357, 250, CheckConnection, true);
    }

    void OpenStore()
    {
        try { using (Process.Start(Bundle.StoreLink())) { } }
        catch (Exception) { MessageBox.Show(this, "Couldn’t open Chrome. Copy the address below into the chosen profile."); }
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
        ActionAt("Control center", 36, 357, 210, Dashboard);
        ActionAt("Close setup", 377, 357, 213, Close, true);
    }
}
