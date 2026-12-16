// Jarvis Core v1 — Strictly Read-Only Windows UI Automation Observer Helper
//
// SAFETY BOUNDARY:
// - Uses ONLY read-only UIAutomationClient properties and GetSupportedPatterns() names.
// - NEVER invokes InvokePattern, TogglePattern, SelectionItemPattern, ValuePattern.SetValue,
//   ExpandCollapsePattern, WindowPattern.Close, SetFocus, or any input injection.
// - NEVER launches/terminates processes, writes files, or executes shell commands.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Windows.Automation;

namespace JarvisWinObserver
{
    [DataContract]
    internal sealed class WindowSummary
    {
        [DataMember(Name = "hwnd")]
        public string Hwnd { get; set; }

        [DataMember(Name = "process_id")]
        public int ProcessId { get; set; }

        [DataMember(Name = "process_name")]
        public string ProcessName { get; set; }

        [DataMember(Name = "title")]
        public string Title { get; set; }

        [DataMember(Name = "class_name")]
        public string ClassName { get; set; }

        [DataMember(Name = "automation_id")]
        public string AutomationId { get; set; }

        [DataMember(Name = "is_enabled")]
        public bool IsEnabled { get; set; }
    }

    [DataContract]
    internal sealed class UiNode
    {
        [DataMember(Name = "name")]
        public string Name { get; set; }

        [DataMember(Name = "automation_id")]
        public string AutomationId { get; set; }

        [DataMember(Name = "control_type")]
        public string ControlType { get; set; }

        [DataMember(Name = "class_name")]
        public string ClassName { get; set; }

        [DataMember(Name = "is_enabled")]
        public bool IsEnabled { get; set; }

        [DataMember(Name = "is_password")]
        public bool IsPassword { get; set; }

        [DataMember(Name = "patterns")]
        public List<string> Patterns { get; set; }

        [DataMember(Name = "text")]
        public string Text { get; set; }

        [DataMember(Name = "toggle_state", EmitDefaultValue = false)]
        public string ToggleState { get; set; }

        [DataMember(Name = "is_selected", EmitDefaultValue = false)]
        public bool? IsSelected { get; set; }

        [DataMember(Name = "expand_collapse_state", EmitDefaultValue = false)]
        public string ExpandCollapseState { get; set; }

        [DataMember(Name = "v_scroll_pct", EmitDefaultValue = false)]
        public double? VerticalScrollPercent { get; set; }

        [DataMember(Name = "h_scroll_pct", EmitDefaultValue = false)]
        public double? HorizontalScrollPercent { get; set; }

        [DataMember(Name = "redacted")]
        public bool Redacted { get; set; }

        [DataMember(Name = "children")]
        public List<UiNode> Children { get; set; }
    }

    [DataContract]
    internal sealed class ObserverResponse
    {
        [DataMember(Name = "status")]
        public string Status { get; set; }

        [DataMember(Name = "completeness")]
        public string Completeness { get; set; }

        [DataMember(Name = "observed_at_utc")]
        public string ObservedAtUtc { get; set; }

        [DataMember(Name = "observer_id")]
        public string ObserverId { get; set; }

        [DataMember(Name = "error_code")]
        public string ErrorCode { get; set; }

        [DataMember(Name = "error_message")]
        public string ErrorMessage { get; set; }

        [DataMember(Name = "windows")]
        public List<WindowSummary> Windows { get; set; }

        [DataMember(Name = "selected_window")]
        public WindowSummary SelectedWindow { get; set; }

        [DataMember(Name = "tree")]
        public UiNode Tree { get; set; }

        [DataMember(Name = "node_count")]
        public int NodeCount { get; set; }

        [DataMember(Name = "redacted_count")]
        public int RedactedCount { get; set; }

        [DataMember(Name = "partial_reasons")]
        public List<string> PartialReasons { get; set; }
    }

    internal static class Program
    {
        private const string ObserverId = "windows.uia.native:1.0";
        private static readonly string[] SensitiveKeywords = new[]
        {
            "password", "passcode", "pin", "secret", "token",
            "api_key", "apikey", "credential", "ssn", "credit_card"
        };

        private static int Main(string[] args)
        {
            string mode = "enumerate";
            string hwndFilter = null;
            int? pidFilter = null;
            string processNameFilter = null;
            string titleContainsFilter = null;
            int maxDepth = 4;
            int maxNodes = 250;
            int timeoutMs = 4000;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (arg == "--mode" && i + 1 < args.Length) mode = args[++i];
                else if (arg == "--hwnd" && i + 1 < args.Length) hwndFilter = args[++i];
                else if (arg == "--pid" && i + 1 < args.Length && int.TryParse(args[i + 1], out int p)) { pidFilter = p; i++; }
                else if (arg == "--process-name" && i + 1 < args.Length) processNameFilter = args[++i];
                else if (arg == "--title-contains" && i + 1 < args.Length) titleContainsFilter = args[++i];
                else if (arg == "--max-depth" && i + 1 < args.Length && int.TryParse(args[i + 1], out int d)) { maxDepth = Math.Max(0, d); i++; }
                else if (arg == "--max-nodes" && i + 1 < args.Length && int.TryParse(args[i + 1], out int n)) { maxNodes = Math.Max(1, n); i++; }
                else if (arg == "--timeout-ms" && i + 1 < args.Length && int.TryParse(args[i + 1], out int t)) { timeoutMs = Math.Max(100, t); i++; }
            }

            var sw = Stopwatch.StartNew();
            var response = new ObserverResponse
            {
                Status = "ok",
                Completeness = "complete",
                ObservedAtUtc = DateTime.UtcNow.ToString("o"),
                ObserverId = ObserverId,
                PartialReasons = new List<string>()
            };

            try
            {
                if (mode == "enumerate")
                {
                    EnumerateWindows(response, sw, timeoutMs);
                }
                else if (mode == "inspect")
                {
                    InspectWindow(response, hwndFilter, pidFilter, processNameFilter, titleContainsFilter, maxDepth, maxNodes, sw, timeoutMs);
                }
                else
                {
                    response.Status = "error";
                    response.Completeness = "unavailable";
                    response.ErrorCode = "invalid_mode";
                    response.ErrorMessage = "Supported modes: enumerate, inspect";
                }
            }
            catch (UnauthorizedAccessException ex)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "access_denied";
                response.ErrorMessage = ex.Message;
            }
            catch (ElementNotAvailableException ex)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "target_stale";
                response.ErrorMessage = ex.Message;
            }
            catch (COMException ex)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "provider_unavailable";
                response.ErrorMessage = ex.Message;
            }
            catch (Exception ex)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "observer_error";
                response.ErrorMessage = ex.Message;
            }

            WriteJson(response);
            return 0;
        }

        private static void EnumerateWindows(ObserverResponse response, Stopwatch sw, int timeoutMs)
        {
            var root = AutomationElement.RootElement;
            if (root == null)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "provider_unavailable";
                response.ErrorMessage = "AutomationElement.RootElement is null";
                return;
            }

            var windows = new List<WindowSummary>();
            var children = root.FindAll(TreeScope.Children, Condition.TrueCondition);
            foreach (AutomationElement win in children)
            {
                if (sw.ElapsedMilliseconds > timeoutMs)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("timeout_during_enumeration");
                    break;
                }
                try
                {
                    windows.Add(BuildWindowSummary(win));
                }
                catch (ElementNotAvailableException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("stale_window_skipped");
                }
                catch (UnauthorizedAccessException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("inaccessible_window_skipped");
                }
                catch (COMException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("provider_error_window_skipped");
                }
            }
            response.Windows = windows;
        }

        private static void InspectWindow(
            ObserverResponse response,
            string hwndFilter,
            int? pidFilter,
            string processNameFilter,
            string titleContainsFilter,
            int maxDepth,
            int maxNodes,
            Stopwatch sw,
            int timeoutMs)
        {
            var root = AutomationElement.RootElement;
            if (root == null)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "provider_unavailable";
                response.ErrorMessage = "AutomationElement.RootElement is null";
                return;
            }

            var matches = new List<KeyValuePair<AutomationElement, WindowSummary>>();
            var children = root.FindAll(TreeScope.Children, Condition.TrueCondition);
            foreach (AutomationElement win in children)
            {
                if (sw.ElapsedMilliseconds > timeoutMs)
                {
                    response.Status = "error";
                    response.Completeness = "unavailable";
                    response.ErrorCode = "timeout";
                    response.ErrorMessage = "Timed out locating target window";
                    return;
                }
                try
                {
                    var summary = BuildWindowSummary(win);
                    if (MatchesFilter(summary, hwndFilter, pidFilter, processNameFilter, titleContainsFilter))
                    {
                        matches.Add(new KeyValuePair<AutomationElement, WindowSummary>(win, summary));
                    }
                }
                catch (Exception)
                {
                    // Skip inaccessible/stale unrelated windows while searching
                }
            }

            if (matches.Count == 0)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "target_not_found";
                response.ErrorMessage = "No matching accessible top-level window found";
                return;
            }
            if (matches.Count > 1 && string.IsNullOrEmpty(hwndFilter) && !pidFilter.HasValue)
            {
                response.Status = "error";
                response.Completeness = "unavailable";
                response.ErrorCode = "target_ambiguous";
                response.ErrorMessage = $"Matched {matches.Count} windows; specify hwnd or process_id";
                response.Windows = new List<WindowSummary>();
                foreach (var m in matches) response.Windows.Add(m.Value);
                return;
            }

            var targetEl = matches[0].Key;
            response.SelectedWindow = matches[0].Value;
            int nodeCount = 0;
            int redactedCount = 0;
            response.Tree = WalkTree(targetEl, 0, maxDepth, maxNodes, ref nodeCount, ref redactedCount, response, sw, timeoutMs);
            response.NodeCount = nodeCount;
            response.RedactedCount = redactedCount;
        }

        private static bool MatchesFilter(
            WindowSummary s,
            string hwndFilter,
            int? pidFilter,
            string processNameFilter,
            string titleContainsFilter)
        {
            if (!string.IsNullOrEmpty(hwndFilter) && !string.Equals(s.Hwnd, hwndFilter, StringComparison.OrdinalIgnoreCase))
                return false;
            if (pidFilter.HasValue && s.ProcessId != pidFilter.Value)
                return false;
            if (!string.IsNullOrEmpty(processNameFilter) && !string.Equals(s.ProcessName, processNameFilter, StringComparison.OrdinalIgnoreCase))
                return false;
            if (!string.IsNullOrEmpty(titleContainsFilter) && (s.Title == null || s.Title.IndexOf(titleContainsFilter, StringComparison.OrdinalIgnoreCase) < 0))
                return false;
            return true;
        }

        private static WindowSummary BuildWindowSummary(AutomationElement win)
        {
            var cur = win.Current;
            int pid = cur.ProcessId;
            string procName = "";
            if (pid > 0)
            {
                try
                {
                    using (var proc = Process.GetProcessById(pid))
                    {
                        procName = proc.ProcessName;
                    }
                }
                catch (Exception)
                {
                    procName = "";
                }
            }
            return new WindowSummary
            {
                Hwnd = "0x" + cur.NativeWindowHandle.ToString("X"),
                ProcessId = pid,
                ProcessName = procName,
                Title = cur.Name ?? "",
                ClassName = cur.ClassName ?? "",
                AutomationId = cur.AutomationId ?? "",
                IsEnabled = cur.IsEnabled
            };
        }

        private static UiNode WalkTree(
            AutomationElement el,
            int depth,
            int maxDepth,
            int maxNodes,
            ref int nodeCount,
            ref int redactedCount,
            ObserverResponse response,
            Stopwatch sw,
            int timeoutMs)
        {
            if (sw.ElapsedMilliseconds > timeoutMs)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("timeout_during_tree_walk"))
                    response.PartialReasons.Add("timeout_during_tree_walk");
                return null;
            }
            if (nodeCount >= maxNodes)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("max_nodes_reached"))
                    response.PartialReasons.Add("max_nodes_reached");
                return null;
            }

            nodeCount++;
            var cur = el.Current;
            string name = cur.Name ?? "";
            string autoId = cur.AutomationId ?? "";
            string className = cur.ClassName ?? "";
            bool isPassword = cur.IsPassword;
            bool sensitive = isPassword || IsSensitiveLabel(name) || IsSensitiveLabel(autoId) || IsSensitiveLabel(className);

            var patterns = new List<string>();
            try
            {
                foreach (var p in el.GetSupportedPatterns())
                {
                    patterns.Add(p.ProgrammaticName);
                }
            }
            catch (Exception)
            {
                response.Completeness = "partial";
                response.PartialReasons.Add("pattern_query_failed");
            }

            string text = null;
            string toggleState = null;
            bool? isSelected = null;
            string expandCollapseState = null;
            double? verticalScrollPercent = null;
            double? horizontalScrollPercent = null;
            try
            {
                if (el.TryGetCurrentPattern(TogglePattern.Pattern, out var toggleObj) &&
                    toggleObj is TogglePattern togglePattern)
                {
                    toggleState = togglePattern.Current.ToggleState.ToString().ToLowerInvariant();
                }
            }
            catch (Exception)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("toggle_pattern_query_failed"))
                    response.PartialReasons.Add("toggle_pattern_query_failed");
            }
            try
            {
                if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var selectionObj) &&
                    selectionObj is SelectionItemPattern selectionPattern)
                    isSelected = selectionPattern.Current.IsSelected;
            }
            catch (Exception)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("selection_pattern_query_failed"))
                    response.PartialReasons.Add("selection_pattern_query_failed");
            }
            try
            {
                if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var expandObj) &&
                    expandObj is ExpandCollapsePattern expandPattern)
                {
                    var currentState = expandPattern.Current.ExpandCollapseState;
                    switch (currentState)
                    {
                        case System.Windows.Automation.ExpandCollapseState.Collapsed:
                            expandCollapseState = "collapsed";
                            break;
                        case System.Windows.Automation.ExpandCollapseState.Expanded:
                            expandCollapseState = "expanded";
                            break;
                        case System.Windows.Automation.ExpandCollapseState.PartiallyExpanded:
                            expandCollapseState = "partially_expanded";
                            break;
                        case System.Windows.Automation.ExpandCollapseState.LeafNode:
                            expandCollapseState = "leaf_node";
                            break;
                    }
                }
            }
            catch (Exception)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("expand_collapse_pattern_query_failed"))
                    response.PartialReasons.Add("expand_collapse_pattern_query_failed");
            }
            try
            {
                if (el.TryGetCurrentPattern(ScrollPattern.Pattern, out var scrollObj) &&
                    scrollObj is ScrollPattern scrollPattern)
                {
                    var current = scrollPattern.Current;
                    verticalScrollPercent = current.VerticalScrollPercent;
                    horizontalScrollPercent = current.HorizontalScrollPercent;
                }
            }
            catch (Exception)
            {
                response.Completeness = "partial";
                if (!response.PartialReasons.Contains("scroll_pattern_query_failed"))
                    response.PartialReasons.Add("scroll_pattern_query_failed");
            }

            bool redacted = false;
            if (sensitive)
            {
                text = "[REDACTED]";
                redacted = true;
                redactedCount++;
            }
            else
            {
                text = ReadTextReadOnly(el);
            }

            var node = new UiNode
            {
                Name = name,
                AutomationId = autoId,
                ControlType = cur.ControlType != null ? cur.ControlType.ProgrammaticName : "",
                ClassName = className,
                IsEnabled = cur.IsEnabled,
                IsPassword = isPassword,
                Patterns = patterns,
                Text = text,
                ToggleState = toggleState,
                IsSelected = isSelected,
                ExpandCollapseState = expandCollapseState,
                VerticalScrollPercent = verticalScrollPercent,
                HorizontalScrollPercent = horizontalScrollPercent,
                Redacted = redacted,
                Children = new List<UiNode>()
            };

            if (depth < maxDepth)
            {
                try
                {
                    var children = el.FindAll(TreeScope.Children, Condition.TrueCondition);
                    foreach (AutomationElement child in children)
                    {
                        var childNode = WalkTree(child, depth + 1, maxDepth, maxNodes, ref nodeCount, ref redactedCount, response, sw, timeoutMs);
                        if (childNode != null) node.Children.Add(childNode);
                    }
                }
                catch (ElementNotAvailableException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("stale_child_element");
                }
                catch (UnauthorizedAccessException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("access_denied_child_element");
                }
                catch (COMException)
                {
                    response.Completeness = "partial";
                    response.PartialReasons.Add("provider_error_child_element");
                }
            }

            return node;
        }

        private static string ReadTextReadOnly(AutomationElement el)
        {
            object patternObj;
            try
            {
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out patternObj) && patternObj is ValuePattern vp)
                {
                    return vp.Current.Value;
                }
            }
            catch (Exception) { }

            try
            {
                if (el.TryGetCurrentPattern(TextPattern.Pattern, out patternObj) && patternObj is TextPattern tp)
                {
                    return tp.DocumentRange.GetText(4096);
                }
            }
            catch (Exception) { }

            return null;
        }

        private static bool IsSensitiveLabel(string value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            string lower = value.ToLowerInvariant();
            foreach (string kw in SensitiveKeywords)
            {
                if (lower.Contains(kw)) return true;
            }
            return false;
        }

        private static void WriteJson(ObserverResponse response)
        {
            var serializer = new DataContractJsonSerializer(typeof(ObserverResponse));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, response);
                Console.OutputEncoding = Encoding.UTF8;
                Console.WriteLine(Encoding.UTF8.GetString(ms.ToArray()));
            }
        }
    }
}
