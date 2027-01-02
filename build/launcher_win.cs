// Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - Native Windows Launcher
// Enables direct taskbar drag-and-drop, right-click "Pin to taskbar",
// embedded crazyalchemy.ico application icon, and zero-console Python launch.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

[assembly: AssemblyTitle("Crazy Alchemy 27")]
[assembly: AssemblyDescription("Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - Enterprise Firewall & Antivirus")]
[assembly: AssemblyProduct("Crazy Alchemy 27")]
[assembly: AssemblyCompany("Vitorius")]
[assembly: AssemblyCopyright("Apache License, Version 2.0 - Vitorius")]
[assembly: AssemblyVersion("1.0.1.0")]
[assembly: AssemblyFileVersion("1.0.1.0")]

namespace CrazyAlchemyLauncher
{
    internal static class Program
    {
        private const string AppUserModelId = "CrazyAlchemy27.SecuritySuite.1.0.1";

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(IntPtr hFile);

        private static bool IsStdOutRedirected()
        {
            try
            {
                IntPtr hOut = GetStdHandle(-11);
                if (hOut == IntPtr.Zero || hOut == new IntPtr(-1)) return false;
                uint fType = GetFileType(hOut);
                return (fType == 1u || fType == 3u); // FILE_TYPE_DISK or FILE_TYPE_PIPE
            }
            catch
            {
                return false;
            }
        }

        private static bool IsElevated()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal wp = new WindowsPrincipal(id);
                    return wp.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        private static void ComRelease(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj))
            {
                try
                {
                    Marshal.FinalReleaseComObject(obj);
                }
                catch
                {
                }
            }
        }

        private static bool TryRunScheduledTaskSchtasks(string taskName, string appDir)
        {
            try
            {
                string schtasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe");
                if (!File.Exists(schtasks))
                {
                    schtasks = "schtasks.exe";
                }

                ProcessStartInfo qPsi = new ProcessStartInfo();
                qPsi.FileName = schtasks;
                qPsi.Arguments = string.Format("/query /tn \"{0}\" /xml", taskName);
                qPsi.UseShellExecute = false;
                qPsi.CreateNoWindow = true;
                qPsi.RedirectStandardOutput = true;
                qPsi.RedirectStandardError = true;
                string taskXml = "";
                using (Process qProc = Process.Start(qPsi))
                {
                    if (qProc == null) return false;
                    taskXml = qProc.StandardOutput.ReadToEnd();
                    qProc.WaitForExit(3000);
                    if (qProc.ExitCode != 0) return false;
                }

                string normDir = appDir.TrimEnd('\\', '/');
                if (!MatchesDirBoundary(taskXml, normDir))
                {
                    return false;
                }

                ProcessStartInfo rPsi = new ProcessStartInfo();
                rPsi.FileName = schtasks;
                rPsi.Arguments = string.Format("/run /tn \"{0}\"", taskName);
                rPsi.UseShellExecute = false;
                rPsi.CreateNoWindow = true;
                using (Process rProc = Process.Start(rPsi))
                {
                    if (rProc == null) return false;
                    rProc.WaitForExit(5000);
                    return rProc.ExitCode == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool TryRunScheduledTask(string taskName, string appDir)
        {
            // Fast in-process Task Scheduler 2.0 COM dispatch (~2ms vs ~300ms for two schtasks.exe spawns)
            object svc = null;
            object folder = null;
            object task = null;
            object def = null;
            object settings = null;
            object actions = null;
            bool comConnected = false;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null)
                {
                    return TryRunScheduledTaskSchtasks(taskName, appDir);
                }

                svc = Activator.CreateInstance(schedType);
                if (svc == null)
                {
                    return TryRunScheduledTaskSchtasks(taskName, appDir);
                }

                svc.GetType().InvokeMember("Connect", BindingFlags.InvokeMethod, null, svc, null);
                comConnected = true;
                folder = svc.GetType().InvokeMember("GetFolder", BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                if (folder == null) return false;

                task = folder.GetType().InvokeMember("GetTask", BindingFlags.InvokeMethod, null, folder, new object[] { taskName });
                if (task == null) return false;

                def = task.GetType().InvokeMember("Definition", BindingFlags.GetProperty, null, task, null);
                if (def == null) return false;

                settings = def.GetType().InvokeMember("Settings", BindingFlags.GetProperty, null, def, null);
                if (settings != null)
                {
                    bool enabled = Convert.ToBoolean(settings.GetType().InvokeMember("Enabled", BindingFlags.GetProperty, null, settings, null));
                    if (!enabled) return false;
                }

                actions = def.GetType().InvokeMember("Actions", BindingFlags.GetProperty, null, def, null);
                if (actions == null) return false;

                int count = Convert.ToInt32(actions.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, actions, null));
                string normDir = appDir.TrimEnd('\\', '/');
                bool matchesDir = false;
                for (int i = 1; i <= count; i++)
                {
                    object act = null;
                    try
                    {
                        act = actions.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, actions, new object[] { i });
                        if (act == null) continue;
                        string p = Convert.ToString(act.GetType().InvokeMember("Path", BindingFlags.GetProperty, null, act, null)) ?? "";
                        string a = Convert.ToString(act.GetType().InvokeMember("Arguments", BindingFlags.GetProperty, null, act, null)) ?? "";
                        string w = Convert.ToString(act.GetType().InvokeMember("WorkingDirectory", BindingFlags.GetProperty, null, act, null)) ?? "";
                        if (MatchesDirBoundary(p, normDir) ||
                            MatchesDirBoundary(a, normDir) ||
                            MatchesDirBoundary(w, normDir))
                        {
                            matchesDir = true;
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        ComRelease(act);
                    }
                    if (matchesDir) break;
                }

                if (!matchesDir) return false;

                object runningTask = null;
                try
                {
                    runningTask = task.GetType().InvokeMember("Run", BindingFlags.InvokeMethod, null, task, new object[] { null });
                }
                finally
                {
                    ComRelease(runningTask);
                }
                return true;
            }
            catch (TargetInvocationException tie)
            {
                Exception inner = tie.InnerException;
                COMException comEx = inner as COMException;
                if (inner is FileNotFoundException || (comEx != null && (uint)comEx.ErrorCode == 0x80070002u))
                {
                    return false;
                }
                if (comConnected) return false;
                return TryRunScheduledTaskSchtasks(taskName, appDir);
            }
            catch
            {
                if (comConnected) return false;
                return TryRunScheduledTaskSchtasks(taskName, appDir);
            }
            finally
            {
                ComRelease(actions);
                ComRelease(settings);
                ComRelease(def);
                ComRelease(task);
                ComRelease(folder);
                ComRelease(svc);
            }
        }

        private static bool MatchesDirBoundary(string text, string normDir)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(normDir)) return false;
            int idx = text.IndexOf(normDir, StringComparison.OrdinalIgnoreCase);
            while (idx >= 0)
            {
                int after = idx + normDir.Length;
                bool okAfter = (after >= text.Length) ||
                               text[after] == '\\' || text[after] == '/' ||
                               text[after] == '"' || text[after] == '\'' ||
                               text[after] == '<' || char.IsWhiteSpace(text[after]);
                if (okAfter) return true;
                idx = text.IndexOf(normDir, idx + 1, StringComparison.OrdinalIgnoreCase);
            }
            return false;
        }

        private static int ComparePythonVersions(string a, string b)
        {
            string[] pa = (a ?? "").Split(new[] { '.', '-', '_' }, StringSplitOptions.RemoveEmptyEntries);
            string[] pb = (b ?? "").Split(new[] { '.', '-', '_' }, StringSplitOptions.RemoveEmptyEntries);
            int maxLen = Math.Max(pa.Length, pb.Length);
            for (int i = 0; i < maxLen; i++)
            {
                int va = 0, vb = 0;
                if (i < pa.Length) int.TryParse(pa[i], out va);
                if (i < pb.Length) int.TryParse(pb[i], out vb);
                if (va != vb) return va.CompareTo(vb);
            }
            return StringComparer.OrdinalIgnoreCase.Compare(a, b);
        }

        private static bool IsWindowsAppsAlias(string path)
        {
            return path.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string FindPythonFromRegistry(string exePrimary, string exeFallback)
        {
            RegistryHive[] hives = new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine };
            RegistryView[] views = Environment.Is64BitOperatingSystem
                ? new[] { RegistryView.Registry64, RegistryView.Registry32 }
                : new[] { RegistryView.Registry32 };

            foreach (RegistryHive hive in hives)
            {
                foreach (RegistryView view in views)
                {
                    try
                    {
                        using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
                        using (RegistryKey core = baseKey.OpenSubKey(@"SOFTWARE\Python\PythonCore"))
                        {
                            if (core == null) continue;
                            string[] versions = core.GetSubKeyNames();
                            Array.Sort(versions, (a, b) => ComparePythonVersions(b, a));
                            foreach (string ver in versions)
                            {
                                using (RegistryKey inst = core.OpenSubKey(ver + @"\InstallPath"))
                                {
                                    if (inst == null) continue;
                                    string execPath = Convert.ToString(inst.GetValue("ExecutablePath")) ?? "";
                                    if (!string.IsNullOrEmpty(execPath) && File.Exists(execPath) && !IsWindowsAppsAlias(execPath))
                                    {
                                        string execDir = Path.GetDirectoryName(execPath) ?? "";
                                        string candPrimary = string.IsNullOrEmpty(execDir) ? execPath : Path.Combine(execDir, exePrimary);
                                        if (File.Exists(candPrimary) && !IsWindowsAppsAlias(candPrimary)) return candPrimary;
                                        return execPath;
                                    }
                                    string dir = Convert.ToString(inst.GetValue("")) ?? "";
                                    if (!string.IsNullOrEmpty(dir))
                                    {
                                        string p1 = Path.Combine(dir, exePrimary);
                                        if (File.Exists(p1) && !IsWindowsAppsAlias(p1)) return p1;
                                        string p2 = Path.Combine(dir, exeFallback);
                                        if (File.Exists(p2) && !IsWindowsAppsAlias(p2)) return p2;
                                    }
                                }
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }
            return null;
        }

        private static string FindPythonExecutable(string appDir, bool preferConsole)
        {
            string exePrimary = preferConsole ? "python.exe" : "pythonw.exe";
            string exeFallback = preferConsole ? "pythonw.exe" : "python.exe";

            // 1. Check bundled Python subfolder if shipped alongside app
            string localPyDir = Path.Combine(appDir, "python");
            string localCand = Path.Combine(localPyDir, exePrimary);
            if (File.Exists(localCand)) return localCand;
            localCand = Path.Combine(localPyDir, exeFallback);
            if (File.Exists(localCand)) return localCand;

            // 2. Fast Windows Registry PythonCore lookup (PEP 514, <1ms)
            string regCand = FindPythonFromRegistry(exePrimary, exeFallback);
            if (!string.IsNullOrEmpty(regCand)) return regCand;

            // 2. Check standard Windows user/system Python installations (newest version first)
            List<string> searchRoots = new List<string>();
            string localApp = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "";
            if (!string.IsNullOrEmpty(localApp))
            {
                searchRoots.Add(Path.Combine(localApp, "Programs", "Python"));
            }
            string progFiles = Environment.GetEnvironmentVariable("ProgramFiles") ?? "C:\\Program Files";
            searchRoots.Add(progFiles);
            searchRoots.Add("C:\\");

            List<string> candidates = new List<string>();
            foreach (string root in searchRoots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                try
                {
                    string[] dirs = Directory.GetDirectories(root, "Python3*");
                    Array.Sort(dirs, (a, b) =>
                    {
                        string sa = Path.GetFileName(a).Substring(6);
                        string sb = Path.GetFileName(b).Substring(6);
                        int va = 0, vb = 0;
                        int.TryParse(sa.Split('-')[0], out va);
                        int.TryParse(sb.Split('-')[0], out vb);
                        int cmp = vb.CompareTo(va);
                        return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(b, a);
                    });
                    foreach (string d in dirs)
                    {
                        string p1 = Path.Combine(d, exePrimary);
                        if (File.Exists(p1) && !IsWindowsAppsAlias(p1)) candidates.Add(p1);
                        string p2 = Path.Combine(d, exeFallback);
                        if (File.Exists(p2) && !IsWindowsAppsAlias(p2)) candidates.Add(p2);
                    }
                }
                catch
                {
                }
            }
            if (candidates.Count > 0) return candidates[0];

            // 3. Fallback to PATH (explicitly skipping WindowsApps Store stubs)
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            string[] pathParts = pathEnv.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string targetName in new[] { exePrimary, exeFallback })
            {
                foreach (string dir in pathParts)
                {
                    try
                    {
                        string clean = dir.Trim().Trim('"');
                        if (string.IsNullOrEmpty(clean) || IsWindowsAppsAlias(clean)) continue;
                        string full = Path.Combine(clean, targetName);
                        if (File.Exists(full) && !IsWindowsAppsAlias(full)) return full;
                    }
                    catch
                    {
                    }
                }
            }

            return null;
        }

        private static string QuoteArg(string arg)
        {
            if (arg == null) return "\"\"";
            if (arg.Length == 0) return "\"\"";
            bool needsQuotes = false;
            foreach (char c in arg)
            {
                if (char.IsWhiteSpace(c) || c == '"')
                {
                    needsQuotes = true;
                    break;
                }
            }
            if (!needsQuotes) return arg;

            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            foreach (char c in arg)
            {
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }
            if (backslashes > 0) sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }

        [STAThread]
        private static int Main(string[] args)
        {
            try
            {
                SetCurrentProcessExplicitAppUserModelID(AppUserModelId);
            }
            catch
            {
            }

            string appDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? Environment.CurrentDirectory;
            string mainScript = Path.Combine(appDir, "main_win.py");
            if (!File.Exists(mainScript))
            {
                MessageBoxW(
                    IntPtr.Zero,
                    "Could not find main_win.py in:\n" + appDir,
                    "Crazy Alchemy - Launch Error",
                    0x10u
                );
                return 1;
            }

            bool forceDirect = false;
            bool isConsoleCli = false;
            bool isMinimizedOnly = false;
            List<string> forwarded = new List<string>();

            foreach (string raw in args)
            {
                string low = (raw ?? "").ToLowerInvariant();
                if (low == "--direct" || low == "--no-task")
                {
                    forceDirect = true;
                    continue;
                }
                forwarded.Add(raw);
                if (low == "--uninstall" || low == "-u" ||
                    low == "--update" || low == "--fleet-init" ||
                    low == "--traces-only" || low == "--unpin-taskbar" ||
                    low == "--service" || low.StartsWith("--service") ||
                    low == "--offline-scan" ||
                    low == "--panic" || low == "--enable-panic" ||
                    low == "--unpanic" || low == "--disable-panic" ||
                    low == "-h" || low == "--help" ||
                    low == "-v" || low == "--version")
                {
                    isConsoleCli = true;
                }
            }

            if (forwarded.Count == 1)
            {
                string only = forwarded[0].ToLowerInvariant();
                if (only == "--minimized" || only == "-m" || only == "--tray")
                {
                    isMinimizedOnly = true;
                }
            }

            bool checkedTaskMiss = false;
            if (!forceDirect && !isConsoleCli && !IsElevated() && (forwarded.Count == 0 || isMinimizedOnly))
            {
                string taskName = isMinimizedOnly ? "CrazyAlchemyAutostart" : "CrazyAlchemy";
                if (TryRunScheduledTask(taskName, appDir))
                {
                    return 0;
                }
                checkedTaskMiss = true;
            }

            string pythonExe = FindPythonExecutable(appDir, isConsoleCli);
            if (string.IsNullOrEmpty(pythonExe))
            {
                MessageBoxW(
                    IntPtr.Zero,
                    "Python 3 runtime was not found.\nPlease run setup.bat to install prerequisites.",
                    "Crazy Alchemy - Python Not Found",
                    0x10u
                );
                return 1;
            }

            List<string> allArgs = new List<string>();
            allArgs.Add(QuoteArg(mainScript));
            foreach (string a in forwarded)
            {
                allArgs.Add(QuoteArg(a));
            }

            bool quietCliFlag = false;
            foreach (string a in forwarded)
            {
                string al = (a ?? "").ToLowerInvariant();
                if (al == "-v" || al == "--version" || al == "-h" || al == "--help")
                {
                    quietCliFlag = true;
                }
            }

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = pythonExe;
            psi.Arguments = string.Join(" ", allArgs.ToArray());
            psi.WorkingDirectory = appDir;
            psi.UseShellExecute = false;
            if (checkedTaskMiss)
            {
                psi.EnvironmentVariables["CRAZY_ALCHEMY_TASK_MISS"] = "1";
            }
            bool redirected = IsStdOutRedirected();
            bool createNoWindow = !isConsoleCli || quietCliFlag || redirected;
            psi.CreateNoWindow = createNoWindow;
            if (isConsoleCli && redirected)
            {
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
            }

            try
            {
                using (Process proc = Process.Start(psi))
                {
                    if (proc == null) return 1;
                    if (isConsoleCli)
                    {
                        if (redirected)
                        {
                            try
                            {
                                var errTask = proc.StandardError.ReadToEndAsync();
                                string outText = proc.StandardOutput.ReadToEnd();
                                if (!string.IsNullOrEmpty(outText)) Console.Write(outText);
                                string errText = errTask.GetAwaiter().GetResult();
                                if (!string.IsNullOrEmpty(errText)) Console.Error.Write(errText);
                            }
                            catch
                            {
                            }
                        }
                        proc.WaitForExit();
                        return proc.ExitCode;
                    }
                    return 0;
                }
            }
            catch (Exception ex)
            {
                MessageBoxW(
                    IntPtr.Zero,
                    "Failed to start Crazy Alchemy:\n" + ex.Message,
                    "Crazy Alchemy - Launch Error",
                    0x10u
                );
                return 1;
            }
        }
    }
}
