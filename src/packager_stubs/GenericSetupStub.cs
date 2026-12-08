using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("GentoolSetupStub")]
[assembly: AssemblyCompany("Dr. Sohil Momin, BHMS")]
[assembly: AssemblyProduct("gentool")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Dr. Sohil Momin, BHMS")]

namespace GentoolSetup
{
    internal class SubStream : Stream
    {
        private readonly Stream _base;
        private readonly long _offset;
        private readonly long _length;
        private long _pos;

        public SubStream(Stream baseStream, long offset, long length)
        {
            _base = baseStream;
            _offset = offset;
            _length = length;
            _pos = 0;
        }

        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return _length; } }
        public override long Position
        {
            get { return _pos; }
            set { Seek(value, SeekOrigin.Begin); }
        }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            long rem = _length - _pos;
            if (rem <= 0) return 0;
            if (count > rem) count = (int)rem;
            long want = _offset + _pos;
            if (_base.Position != want)
                _base.Position = want;
            int n = _base.Read(buffer, offset, count);
            _pos += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin)
        {
            long target = 0;
            if (origin == SeekOrigin.Begin) target = offset;
            else if (origin == SeekOrigin.Current) target = _pos + offset;
            else if (origin == SeekOrigin.End) target = _length + offset;
            if (target < 0) target = 0;
            if (target > _length) target = _length;
            _pos = target;
            return _pos;
        }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }

    /// <summary>Seekable view over contiguous &lt;Setup&gt;.gtpak.001/.002 spans.</summary>
    internal class MultiPartStream : Stream
    {
        private readonly string[] _paths;
        private readonly long[] _starts;
        private readonly long _length;
        private long _pos;
        private int _index = -1;
        private FileStream _current;

        public MultiPartStream(string[] paths)
        {
            _paths = paths;
            _starts = new long[paths.Length];
            long total = 0;
            for (int i = 0; i < paths.Length; i++)
            {
                _starts[i] = total;
                total += new FileInfo(paths[i]).Length;
            }
            _length = total;
        }

        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return _length; } }
        public override long Position
        {
            get { return _pos; }
            set { Seek(value, SeekOrigin.Begin); }
        }
        public override void Flush() { }

        private void EnsureIndex(int index)
        {
            if (_index == index) return;
            if (_current != null) _current.Dispose();
            _index = index;
            if (index >= 0 && index < _paths.Length)
                _current = new FileStream(_paths[index], FileMode.Open, FileAccess.Read, FileShare.Read, 1048576);
            else
                _current = null;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int written = 0;
            while (written < count && _pos < _length)
            {
                int idx = 0;
                for (int i = _paths.Length - 1; i >= 0; i--)
                {
                    if (_pos >= _starts[i]) { idx = i; break; }
                }
                EnsureIndex(idx);
                if (_current == null) break;
                long local = _pos - _starts[idx];
                if (_current.Position != local) _current.Position = local;
                int want = (int)Math.Min(count - written, _starts[idx] + _current.Length - _pos);
                if (want <= 0) { _pos++; continue; }
                int n = _current.Read(buffer, offset + written, want);
                if (n <= 0) break;
                _pos += n;
                written += n;
            }
            return written;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long target;
            if (origin == SeekOrigin.Begin) target = offset;
            else if (origin == SeekOrigin.Current) target = _pos + offset;
            else target = _length + offset;
            _pos = Math.Max(0, Math.Min(_length, target));
            return _pos;
        }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }

    public class SetupConfig
    {
        public string AppName = "LegacyApp";
        public string Version = "1.0.0";
        public string Publisher = "gentool";
        public string DefaultDir = @"C:\LegacyApp";
        public string MainExe = "app.exe";
        public string UninstallKey = "GentoolLegacyApp";
        public string IniFile = "";
        public string[] WritableDirs = new string[0];
        public bool PerMachine = false;
    }

    public class InstallerForm : Form
    {
        private const string Magic = "GTSK2026";
        private const string SplitMagic = "GTSP2026";
        private static readonly string _GentoolAttribution = "GENTOOL::Dr. Sohil Momin, BHMS";
        private readonly string _selfPath;
        private readonly long _payloadOffset;
        private readonly long _payloadLength;
        private readonly SetupConfig _cfg;

        private TextBox _txtPath;
        private CheckBox _chkDesktop;
        private CheckBox _chkStartMenu;
        private CheckBox _chkLaunch;
        private Panel _pageWelcome;
        private Panel _pageProgress;
        private Panel _pageFinish;
        private ProgressBar _progress;
        private Label _lblStatus;
        private Label _lblFile;
        private Label _lblDoneInfo;
        private Button _btnNext;
        private Button _btnCancel;
        private bool _installing;
        private bool _finished;
        private string _installedDir = "";
        private readonly bool _split;

        public InstallerForm(string selfPath, long payloadOffset, long payloadLength, SetupConfig cfg, bool split)
        {
            _selfPath = selfPath;
            _payloadOffset = payloadOffset;
            _payloadLength = payloadLength;
            _cfg = cfg;
            _split = split;
            InitUI();
        }

        private void InitUI()
        {
            Text = _cfg.AppName + " Setup";
            ClientSize = new Size(560, 360);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);

            var header = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Color.FromArgb(24, 64, 110) };
            header.Controls.Add(new Label
            {
                Text = _cfg.AppName + " " + _cfg.Version,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
                Location = new Point(20, 10),
                AutoSize = true
            });
            header.Controls.Add(new Label
            {
                Text = "Standalone Windows 10/11 Installer (gentool)",
                ForeColor = Color.FromArgb(205, 224, 245),
                Location = new Point(22, 38),
                AutoSize = true
            });
            Controls.Add(header);

            Controls.Add(new Panel { BackColor = Color.LightGray, Location = new Point(0, 306), Size = new Size(560, 1) });
            _btnNext = new Button { Text = "Install", Location = new Point(372, 319), Size = new Size(84, 28) };
            _btnCancel = new Button { Text = "Cancel", Location = new Point(464, 319), Size = new Size(84, 28) };
            _btnNext.Click += OnNextClick;
            _btnCancel.Click += (s, e) => { if (!_installing) Close(); };
            Controls.Add(_btnNext);
            Controls.Add(_btnCancel);

            _pageWelcome = new Panel { Location = new Point(20, 78), Size = new Size(520, 218) };
            _pageWelcome.Controls.Add(new Label { Text = "Choose destination folder (non-Program Files recommended for legacy apps):", Location = new Point(0, 8), Size = new Size(520, 34) });
            _txtPath = new TextBox { Text = _cfg.DefaultDir, Location = new Point(0, 50), Size = new Size(424, 25) };
            var btnBrowse = new Button { Text = "Browse...", Location = new Point(432, 49), Size = new Size(86, 27) };
            btnBrowse.Click += (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { SelectedPath = _txtPath.Text })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK) _txtPath.Text = fbd.SelectedPath;
                }
            };
            _chkDesktop = new CheckBox { Text = "Create Desktop shortcut", Checked = true, Location = new Point(0, 96), AutoSize = true };
            _chkStartMenu = new CheckBox { Text = "Create Start Menu shortcut", Checked = true, Location = new Point(0, 124), AutoSize = true };
            _pageWelcome.Controls.AddRange(new Control[] { _txtPath, btnBrowse, _chkDesktop, _chkStartMenu });
            Controls.Add(_pageWelcome);

            _pageProgress = new Panel { Location = new Point(20, 78), Size = new Size(520, 218), Visible = false };
            _lblStatus = new Label { Text = "Installing...", Location = new Point(0, 20), Size = new Size(520, 24), Font = new Font("Segoe UI", 10f, FontStyle.Bold) };
            _progress = new ProgressBar { Location = new Point(0, 56), Size = new Size(520, 24) };
            _lblFile = new Label { Text = "", Location = new Point(0, 92), Size = new Size(520, 40), ForeColor = Color.DimGray };
            _pageProgress.Controls.AddRange(new Control[] { _lblStatus, _progress, _lblFile });
            Controls.Add(_pageProgress);

            _pageFinish = new Panel { Location = new Point(20, 78), Size = new Size(520, 218), Visible = false };
            _pageFinish.Controls.Add(new Label { Text = "Installation Complete", Location = new Point(0, 12), AutoSize = true, Font = new Font("Segoe UI", 12f, FontStyle.Bold) });
            _lblDoneInfo = new Label { Location = new Point(0, 48), Size = new Size(520, 56) };
            _chkLaunch = new CheckBox { Text = "Launch " + _cfg.AppName + " now", Checked = true, Location = new Point(0, 114), AutoSize = true };
            _pageFinish.Controls.AddRange(new Control[] { _lblDoneInfo, _chkLaunch });
            Controls.Add(_pageFinish);
        }

        private void OnNextClick(object sender, EventArgs e)
        {
            if (_finished)
            {
                string exe = Path.Combine(_installedDir, _cfg.MainExe.Replace('/', '\\'));
                if (_chkLaunch.Checked && File.Exists(exe))
                    Process.Start(new ProcessStartInfo { FileName = exe, WorkingDirectory = Path.GetDirectoryName(exe) });
                Close();
                return;
            }
            if (_installing) return;
            _installedDir = Path.GetFullPath(_txtPath.Text.Trim());
            bool desk = _chkDesktop.Checked, sm = _chkStartMenu.Checked;
            _installing = true;
            _btnNext.Enabled = false;
            _btnCancel.Enabled = false;
            _pageWelcome.Visible = false;
            _pageProgress.Visible = true;

            new Thread(() =>
            {
                try
                {
                    PerformInstall(_selfPath, _payloadOffset, _payloadLength, _cfg, _installedDir, desk, sm, (pct, msg) =>
                    {
                        BeginInvoke((Action)(() => { _progress.Value = Math.Max(0, Math.Min(100, pct)); _lblStatus.Text = "Installing... " + pct + "%"; _lblFile.Text = msg; }));
                    }, _split);
                    BeginInvoke((Action)(() =>
                    {
                        _installing = false; _finished = true;
                        _pageProgress.Visible = false; _pageFinish.Visible = true;
                        _lblDoneInfo.Text = _cfg.AppName + " installed to:\r\n" + _installedDir;
                        _btnNext.Text = "Finish"; _btnNext.Enabled = true; _btnCancel.Visible = false;
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke((Action)(() => { _installing = false; _btnNext.Enabled = true; _btnCancel.Enabled = true; MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }));
                }
            }) { IsBackground = true }.Start();
        }

        private static string UnescapeJson(string s)
        {
            return Regex.Replace(s, @"\\([\\""/bfnrt])", m =>
            {
                switch (m.Groups[1].Value)
                {
                    case "\\": return "\\";
                    case "\"": return "\"";
                    case "/": return "/";
                    case "b": return "\b";
                    case "f": return "\f";
                    case "n": return "\n";
                    case "r": return "\r";
                    case "t": return "\t";
                    default: return m.Groups[1].Value;
                }
            });
        }

        private static string ExtractJsonString(string json, string key, string fallback)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
            return m.Success ? UnescapeJson(m.Groups[1].Value) : fallback;
        }

        private static bool ExtractJsonBool(string json, string key, bool fallback)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(true|false|1|0)", RegexOptions.IgnoreCase);
            if (!m.Success) return fallback;
            string v = m.Groups[1].Value.ToLowerInvariant();
            return v == "true" || v == "1";
        }

        private static int DirectorySizeKb(string dir)
        {
            try
            {
                long total = 0;
                foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                {
                    try { total += new FileInfo(f).Length; } catch { }
                }
                long kb = total / 1024;
                return kb > int.MaxValue ? int.MaxValue : (int)kb;
            }
            catch { return 0; }
        }

        private static string[] ExtractJsonStringArray(string json, string key)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\\[(.*?)\\]", RegexOptions.Singleline);
            if (!m.Success) return new string[0];
            var items = new List<string>();
            foreach (Match sm in Regex.Matches(m.Groups[1].Value, "\"((?:\\\\.|[^\"\\\\])*)\""))
                items.Add(UnescapeJson(sm.Groups[1].Value));
            return items.ToArray();
        }

        private static SetupConfig ReadConfig(string selfPath, long payloadOffset, long payloadLength)
        {
            var cfg = new SetupConfig();
            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1048576))
            using (var sub = new SubStream(fs, payloadOffset, payloadLength))
            using (var zip = new ZipArchive(sub, ZipArchiveMode.Read))
            {
                ZipArchiveEntry e = zip.GetEntry("__gentool_setup__.json");
                if (e != null)
                {
                    using (var sr = new StreamReader(e.Open(), Encoding.UTF8))
                    {
                        string j = sr.ReadToEnd();
                        cfg.AppName = ExtractJsonString(j, "app_name", cfg.AppName);
                        cfg.Version = ExtractJsonString(j, "version", cfg.Version);
                        cfg.Publisher = ExtractJsonString(j, "publisher", cfg.Publisher);
                        cfg.DefaultDir = ExtractJsonString(j, "default_dir", cfg.DefaultDir);
                        cfg.MainExe = ExtractJsonString(j, "main_exe", cfg.MainExe);
                        cfg.UninstallKey = ExtractJsonString(j, "uninstall_key", cfg.UninstallKey);
                        cfg.IniFile = ExtractJsonString(j, "ini_file", cfg.IniFile);
                        cfg.WritableDirs = ExtractJsonStringArray(j, "writable_dirs");
                        cfg.PerMachine = ExtractJsonBool(j, "per_machine", cfg.PerMachine);
                    }
                }
            }
            return cfg;
        }

        public static string[] FindParts(string selfPath)
        {
            var parts = new List<string>();
            string dir = Path.GetDirectoryName(selfPath);
            string stem = Path.GetFileNameWithoutExtension(selfPath);
            for (int i = 1; i <= 9999; i++)
            {
                string path = Path.Combine(dir, stem + ".gtpak." + i.ToString("000"));
                if (!File.Exists(path)) break;
                parts.Add(path);
            }
            return parts.ToArray();
        }

        public static void PerformInstall(string selfPath, long payloadOffset, long payloadLength, SetupConfig cfg, string targetDir, bool desktopShortcut, bool startMenuShortcut, Action<int, string> progressCb, bool split = false)
        {
            Directory.CreateDirectory(targetDir);
            string fullTarget = Path.GetFullPath(targetDir).TrimEnd('\\') + "\\";

            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1048576))
            using (Stream payload = split ? (Stream)new MultiPartStream(FindParts(selfPath)) : new SubStream(fs, payloadOffset, payloadLength))
            using (var zip = new ZipArchive(payload, ZipArchiveMode.Read))
            {
                int total = zip.Entries.Count;
                int done = 0, lastPct = -1;
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    done++;
                    if (!entry.FullName.StartsWith("payload/", StringComparison.OrdinalIgnoreCase)) continue;
                    string rel = entry.FullName.Substring("payload/".Length).Replace('/', '\\');
                    if (string.IsNullOrEmpty(rel)) continue;
                    string destPath = Path.GetFullPath(Path.Combine(targetDir, rel));
                    if (!destPath.StartsWith(fullTarget, StringComparison.OrdinalIgnoreCase)) continue;

                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        Directory.CreateDirectory(destPath);
                    }
                    else
                    {
                        string parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                        if (File.Exists(destPath))
                        {
                            try { File.SetAttributes(destPath, File.GetAttributes(destPath) & ~FileAttributes.ReadOnly); } catch { }
                        }
                        entry.ExtractToFile(destPath, true);
                    }

                    int pct = total > 0 ? (done * 100) / total : 100;
                    if (pct != lastPct || done == total)
                    {
                        lastPct = pct;
                        if (progressCb != null) progressCb(pct, rel);
                    }
                }
            }

            if (!string.IsNullOrEmpty(cfg.IniFile))
            {
                string iniPath = Path.Combine(targetDir, cfg.IniFile.Replace('/', '\\'));
                if (File.Exists(iniPath))
                {
                    try { File.SetAttributes(iniPath, File.GetAttributes(iniPath) & ~FileAttributes.ReadOnly); } catch { }
                    string[] lines = File.ReadAllLines(iniPath, Encoding.GetEncoding(1252));
                    var outLines = new List<string>(lines.Length);
                    var coordRe = new Regex(@"^([A-Za-z0-9_.\-]*(?:Hor|Vert|Left|Top|PosX|PosY|X|Y))\s*=\s*(-?\d+)\s*$", RegexOptions.IgnoreCase);
                    foreach (string ln in lines)
                    {
                        if (string.IsNullOrWhiteSpace(ln)) continue;
                        string cur = ln;
                        var m = coordRe.Match(cur.Trim());
                        if (m.Success)
                        {
                            long val;
                            if (long.TryParse(m.Groups[2].Value, out val) && Math.Abs(val) >= 3200)
                            {
                                string k = m.Groups[1].Value;
                                bool isVert = k.EndsWith("vert", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("top", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("posy", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("y", StringComparison.OrdinalIgnoreCase);
                                cur = k + "=" + (isVert ? "80" : "40");
                            }
                        }
                        outLines.Add(cur);
                    }
                    File.WriteAllLines(iniPath, outLines.ToArray(), Encoding.GetEncoding(1252));
                }
            }

            if (cfg.WritableDirs != null)
            {
                foreach (string wd in cfg.WritableDirs)
                {
                    if (string.IsNullOrWhiteSpace(wd)) continue;
                    string wdPath = Path.GetFullPath(Path.Combine(targetDir, wd.Replace('/', '\\')));
                    if (wdPath.StartsWith(fullTarget, StringComparison.OrdinalIgnoreCase))
                        Directory.CreateDirectory(wdPath);
                }
            }

            string uninstPath = Path.Combine(targetDir, "Uninstall.exe");
            using (var src = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var dst = new FileStream(uninstPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buf = new byte[65536];
                long rem = payloadOffset;
                while (rem > 0)
                {
                    int n = src.Read(buf, 0, (int)Math.Min(buf.Length, rem));
                    if (n <= 0) break;
                    dst.Write(buf, 0, n);
                    rem -= n;
                }
            }

            string exePath = Path.Combine(targetDir, cfg.MainExe.Replace('/', '\\'));
            string exeDir = Path.GetDirectoryName(exePath);
            if (desktopShortcut && File.Exists(exePath))
                CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), cfg.AppName + ".lnk"), exePath, exeDir, exePath);
            if (startMenuShortcut && File.Exists(exePath))
            {
                string smDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", cfg.AppName);
                Directory.CreateDirectory(smDir);
                CreateShortcut(Path.Combine(smDir, cfg.AppName + ".lnk"), exePath, exeDir, exePath);
                CreateShortcut(Path.Combine(smDir, "Uninstall " + cfg.AppName + ".lnk"), uninstPath, targetDir, uninstPath);
            }

            // Per-machine goes to HKLM and needs elevation; per-user stays in HKCU
            // and installs without a UAC prompt. Registering in the hive the user
            // actually installed into is what makes Apps & Features show one entry
            // rather than a stale one under a different account.
            RegistryKey hive = cfg.PerMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using (RegistryKey rk = hive.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + cfg.UninstallKey))
            {
                if (rk != null)
                {
                    rk.SetValue("DisplayName", cfg.AppName + " " + cfg.Version);
                    // DisplayVersion is the column Apps & Features actually reads;
                    // without it the Version column stays blank even though the
                    // version is in DisplayName.
                    rk.SetValue("DisplayVersion", cfg.Version);
                    rk.SetValue("Publisher", cfg.Publisher);
                    rk.SetValue("InstallLocation", targetDir);
                    rk.SetValue("DisplayIcon", exePath);
                    rk.SetValue("UninstallString", "\"" + uninstPath + "\" /uninstall \"" + targetDir + "\"");
                    // QuietUninstallString is what winget and most deployment tools
                    // look for; without it they fall back to prompting.
                    rk.SetValue("QuietUninstallString", "\"" + uninstPath + "\" /uninstall \"" + targetDir + "\" /silent");
                    rk.SetValue("EstimatedSize", DirectorySizeKb(targetDir), RegistryValueKind.DWord);
                    rk.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    rk.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                }
            }
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string workDir, string iconPath)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                object shell = Activator.CreateInstance(shellType);
                try
                {
                    object sc = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                    Type scType = sc.GetType();
                    scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { targetPath });
                    scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { workDir });
                    scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { iconPath + ",0" });
                    scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
                }
                finally { Marshal.ReleaseComObject(shell); }
            }
            catch { }
        }

        private static bool HasShellMetaChars(string s)
        {
            return s.IndexOfAny(new[] { '"', '&', '|', '>', '<', '^', '%', '\r', '\n' }) >= 0;
        }

        private static int RunUninstall(string targetDir, bool silent, SetupConfig cfg)
        {
            if (string.IsNullOrEmpty(targetDir)) targetDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            string fullDir = Path.GetFullPath(targetDir).TrimEnd('\\');
            string root = Path.GetPathRoot(fullDir).TrimEnd('\\');
            if (string.IsNullOrEmpty(fullDir) || fullDir.Equals(root, StringComparison.OrdinalIgnoreCase) || HasShellMetaChars(fullDir))
                return 1;
            if (!File.Exists(Path.Combine(fullDir, "Uninstall.exe")) && !File.Exists(Path.Combine(fullDir, cfg.MainExe.Replace('/', '\\'))))
                return 1;
            if (!silent)
            {
                if (MessageBox.Show("Remove application from:\r\n" + fullDir + " ?", "Uninstall", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                    return 0;
            }
            if (cfg != null && !string.IsNullOrEmpty(cfg.UninstallKey))
            {
                try
                {
                    Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + cfg.UninstallKey, false);
                }
                catch { }
                try
                {
                    Registry.LocalMachine.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + cfg.UninstallKey, false);
                }
                catch { }
            }
            string bat = Path.Combine(Path.GetTempPath(), "gentool_uninst_" + Guid.NewGuid().ToString("N") + ".cmd");
            File.WriteAllText(bat, "@echo off\r\nping 127.0.0.1 -n 3 > nul\r\nattrib -r -s -h \"" + fullDir + "\\*\" /s /d >nul 2>&1\r\nrmdir /s /q \"" + fullDir + "\"\r\ndel /f /q \"%~f0\"\r\n");
            Process.Start(new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c \"" + bat + "\"", WindowStyle = ProcessWindowStyle.Hidden, CreateNoWindow = true });
            return 0;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string selfPath = Process.GetCurrentProcess().MainModule.FileName;
            bool doUninst = Path.GetFileName(selfPath).Equals("Uninstall.exe", StringComparison.OrdinalIgnoreCase);
            bool silent = false;
            bool noShortcuts = false;
            string argDir = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].Equals("/S", StringComparison.OrdinalIgnoreCase) || args[i].Equals("/SILENT", StringComparison.OrdinalIgnoreCase)) silent = true;
                else if (args[i].Equals("/NOSHORTCUTS", StringComparison.OrdinalIgnoreCase) || args[i].Equals("--no-shortcuts", StringComparison.OrdinalIgnoreCase)) noShortcuts = true;
                else if (args[i].StartsWith("/D=", StringComparison.OrdinalIgnoreCase)) argDir = args[i].Substring(3).Trim('"');
                else if (args[i].StartsWith("--target=", StringComparison.OrdinalIgnoreCase)) argDir = args[i].Substring(9).Trim('"');
                else if (args[i].Equals("/uninstall", StringComparison.OrdinalIgnoreCase)) { doUninst = true; if (i + 1 < args.Length) argDir = args[++i].Trim('"'); }
            }

            long off = -1, len = 0;
            string footerMagic = "";
            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (fs.Length > 16)
                {
                    fs.Position = fs.Length - 16;
                    byte[] footer = new byte[16];
                    fs.Read(footer, 0, 16);
                    footerMagic = Encoding.ASCII.GetString(footer, 8, 8);
                    if (footerMagic == Magic || footerMagic == SplitMagic)
                    {
                        off = BitConverter.ToInt64(footer, 0);
                        len = (fs.Length - 16) - off;
                    }
                }
            }
            bool split = footerMagic == SplitMagic;
            if (split && FindParts(selfPath).Length == 0)
            {
                if (!silent) MessageBox.Show("Installer payload volumes (.gtpak.001...) are missing.", "Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            SetupConfig cfg = (off > 0 && len > 0) ? ReadConfig(selfPath, off, len) : new SetupConfig();
            if (doUninst) return RunUninstall(argDir, silent, cfg);
            if (off <= 0 || len <= 0)
            {
                if (!silent) MessageBox.Show("Installer payload not found or corrupted.", "Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            if (silent)
            {
                try
                {
                    PerformInstall(selfPath, off, len, cfg, string.IsNullOrEmpty(argDir) ? cfg.DefaultDir : argDir, !noShortcuts, !noShortcuts, null, split);
                    return 0;
                }
                catch (Exception ex)
                {
                    try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "gentool_setup_error.log"), ex.ToString()); } catch { }
                    return 1;
                }
            }
            Application.Run(new InstallerForm(selfPath, off, len, cfg, split));
            return 0;
        }
    }
}
