# -*- coding: utf-8 -*-
from burp import IBurpExtender, ITab
from javax.swing import (JPanel, JTextArea, JButton, JScrollPane,
                         Box, JLabel, JSplitPane, JEditorPane, JFileChooser, JOptionPane,
                         JTable, JComboBox, JTextField, JCheckBox, JTabbedPane)
from javax.swing import SwingUtilities
from javax.swing.table import DefaultTableModel
from java.awt import Font, BorderLayout, Dimension
from java.awt.event import ActionListener
from java.io import File, BufferedWriter, FileWriter
from java.net import URL
from java.util import ArrayList
from java.lang import String as JString
from java.util.concurrent import Executors, TimeUnit
import threading
import urlparse # Use urlparse for Python 2.7 (Jython)
import cgi # Import cgi for escaping HTML
import re

# We use threading to run the scan in the background
# without freezing Burp's UI.

# --- Define headers to check ---
HEADERS_TO_CHECK = [
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Access-Control-Allow-Methods",
    "Cache-Control"
]

# HTTP methods that should never be permitted via CORS / at all on a production endpoint
HIGH_RISK_CORS_METHODS = ["TRACE", "CONNECT"]
# HTTP methods that are not inherently dangerous but warrant a caution note if exposed cross-origin
CAUTION_CORS_METHODS = ["PUT", "DELETE"]

# --- Header attribute/value validators -----------------------------------
# Each function receives the raw header value (or None if the header was
# absent) and returns a (status, note) tuple. "status" is one of:
#   Missing / Present / Misconfigured / N/A
# "note" is a short, human readable explanation used in the detailed report.

def _check_hsts_value(value):
    """Validate Strict-Transport-Security max-age / includeSubDomains."""
    if value is None:
        return ("Missing", "Header not present")
    v = value.lower()
    issues = []
    match = re.search(r'max-age\s*=\s*(\d+)', v)
    if not match:
        issues.append("no 'max-age' directive found")
    else:
        max_age = int(match.group(1))
        if max_age <= 0:
            issues.append("'max-age' is 0 (HSTS effectively disabled)")
        elif max_age < 31536000:
            issues.append("'max-age' is only {}s (recommended >= 31536000, i.e. 1 year)".format(max_age))
    if "includesubdomains" not in v:
        issues.append("missing 'includeSubDomains'")
    if issues:
        return ("Misconfigured", "; ".join(issues))
    return ("Present", "max-age and includeSubDomains correctly configured")

def _check_csp_value(value):
    """Validate Content-Security-Policy for common weakening directives."""
    if value is None:
        return ("Missing", "Header not present")
    # Parse into {directive: [sources]}; first occurrence wins (per CSP spec)
    directives = {}
    for part in value.lower().split(";"):
        tokens = part.split()
        if tokens and tokens[0] not in directives:
            directives[tokens[0]] = tokens[1:]

    def effective(name):
        # script-src / style-src fall back to default-src when not defined
        if name in directives:
            return name, directives[name]
        if "default-src" in directives:
            return "default-src", directives["default-src"]
        return None, None

    def has_nonce_or_hash(srcs):
        # In CSP Level 2+, a nonce/hash makes browsers ignore 'unsafe-inline'
        return any(s.startswith("'nonce-") or s.startswith("'sha256-") or
                   s.startswith("'sha384-") or s.startswith("'sha512-") for s in srcs)

    issues = []
    s_name, s_srcs = effective("script-src")
    if s_srcs is None:
        issues.append("missing both 'default-src' and 'script-src' directives (no script restriction)")
    else:
        if "'unsafe-inline'" in s_srcs and not has_nonce_or_hash(s_srcs):
            issues.append("[High] '{}' allows 'unsafe-inline' - inline <script> runs, CSP gives little XSS protection".format(s_name))
        if "'unsafe-eval'" in s_srcs:
            issues.append("[Medium] '{}' allows 'unsafe-eval' - eval()/new Function() permitted".format(s_name))
        if "*" in s_srcs or "http:" in s_srcs or "https:" in s_srcs or "data:" in s_srcs:
            issues.append("[High] '{}' allows scripts from any origin ('*', 'http:', 'https:' or 'data:')".format(s_name))

    st_name, st_srcs = effective("style-src")
    if st_srcs is not None:
        if "'unsafe-inline'" in st_srcs and not has_nonce_or_hash(st_srcs):
            issues.append("[Low] '{}' allows 'unsafe-inline' - inline CSS permitted (CSS injection / UI redressing risk, not script execution)".format(st_name))
        if "*" in st_srcs:
            issues.append("[Low] '{}' allows styles from any origin ('*')".format(st_name))

    if "default-src" in directives and "*" in directives["default-src"]:
        issues.append("[Medium] 'default-src' uses a wildcard ('*') source")
    if issues:
        return ("Misconfigured", "; ".join(issues))
    return ("Present", "No wildcard / unsafe-inline / unsafe-eval directives found")

def _check_xfo_value(value):
    """Validate X-Frame-Options is one of the three recognised values."""
    if value is None:
        return ("Missing", "Header not present")
    v = value.strip().lower()
    if v == "deny" or v == "sameorigin" or v.startswith("allow-from"):
        return ("Present", "")
    return ("Misconfigured", "Unrecognized value '{}' (expected DENY, SAMEORIGIN or ALLOW-FROM uri)".format(value))

def _check_xcto_value(value):
    """Validate X-Content-Type-Options is exactly 'nosniff'."""
    if value is None:
        return ("Missing", "Header not present")
    if value.strip().lower() != "nosniff":
        return ("Misconfigured", "Value should be exactly 'nosniff', found '{}'".format(value))
    return ("Present", "")

def _check_xxss_value(value):
    """
    X-XSS-Protection is deprecated. Best practice is to remove/disable it and
    rely on Content-Security-Policy instead, so its absence is NOT a finding.
    """
    if value is None:
        return ("N/A", "Not present (fine - deprecated header, rely on CSP for XSS mitigation)")
    v = value.strip()
    if v == "0":
        return ("Present", "Explicitly disabled, as recommended")
    return ("Misconfigured", "Deprecated header is enabled ('{}'). Remove it or set it to '0' and rely on CSP instead".format(value))

def _check_cors_methods_value(value):
    """
    Validate Access-Control-Allow-Methods. Only meaningful when the server
    actually returns it (typically on CORS/OPTIONS preflight responses).
    """
    if value is None:
        return ("N/A", "Header not observed on this response (only applies to CORS preflight responses)")
    methods = [m.strip().upper() for m in value.split(",") if m.strip()]
    high_risk = [m for m in methods if m in HIGH_RISK_CORS_METHODS]
    caution = [m for m in methods if m in CAUTION_CORS_METHODS]
    if high_risk:
        return ("Misconfigured", "Dangerous method(s) allowed: {}. TRACE/CONNECT should be explicitly disabled".format(", ".join(high_risk)))
    if caution:
        return ("Present", "Allowed: {}. Note: {} should only be permitted if actually required".format(", ".join(methods), ", ".join(caution)))
    return ("Present", "Allowed: {}".format(", ".join(methods)) if methods else "")

def _check_cache_control_value(present_headers_map):
    """
    Validate Cache-Control against the two recommended patterns:
      1) Strict (no caching at all): no-store
         (optionally + no-cache, must-revalidate, max-age=0, Pragma: no-cache, Expires: 0)
      2) Revalidate (store, but always check with the server first): no-cache
         + a validator (ETag or Last-Modified).
    Per RFC 9111, 'no-cache' already forces revalidation on EVERY use, so
    'must-revalidate' is redundant alongside it and is not required.
    """
    cache_control = present_headers_map.get("cache-control")
    if cache_control is None:
        return ("Missing", "No Cache-Control header found; responses may be cached indefinitely by the browser")
    v = cache_control.lower()
    directives = [d.strip().split("=", 1)[0] for d in v.split(",") if d.strip()]
    has_no_store = "no-store" in directives
    has_no_cache = "no-cache" in directives
    pragma = present_headers_map.get("pragma", "")
    expires = present_headers_map.get("expires", "")
    etag = present_headers_map.get("etag")
    last_modified = present_headers_map.get("last-modified")

    if has_no_store:
        notes = ["Strict no-cache policy (no-store)"]
        if "no-cache" not in pragma.lower():
            notes.append("tip: add 'Pragma: no-cache' for legacy HTTP/1.0 caches")
        if expires.strip() != "0":
            notes.append("tip: add 'Expires: 0' for legacy caches")
        return ("Present", "; ".join(notes))
    if has_no_cache:
        validators = []
        if etag:
            validators.append("ETag")
        if last_modified:
            validators.append("Last-Modified")
        if validators:
            return ("Present", "Revalidate-every-time policy (no-cache) with validator: {}".format(", ".join(validators)))
        return ("Present", "Revalidate-every-time policy (no-cache); note: no ETag/Last-Modified, so every request re-downloads the full response")
    return ("Misconfigured", "Neither 'no-store' nor 'no-cache' is set; response may be cached and reused without revalidation")
# ---------------------------------------------------------------------------

class _CallbackActionListener(ActionListener):
    """Explicit ActionListener wrapper (JComboBox already has its own actionPerformed method,
    so Jython's 'component.actionPerformed = fn' shortcut cannot be used on it)."""
    def __init__(self, callback):
        self._callback = callback

    def actionPerformed(self, event):
        self._callback(event)

class BurpExtender(IBurpExtender, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Missing Header Checker")
        
        # --- NEW: Store last scan results ---
        self._last_scan_results = []

        # --- Create GUI ---
        self._panel = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        self._panel.setResizeWeight(0.3) 

        # Top Panel (Input)
        input_panel = JPanel(BorderLayout(10, 10))
        input_box = Box.createVerticalBox()
        input_box.add(JLabel("Enter URLs (one per line, comma-separated allowed):"))
        self._url_input = JTextArea(10, 80)
        self._url_input.setText("https://google.com, https://example.com\nhttps://owasp.org")
        input_box.add(JScrollPane(self._url_input))

        # --- NEW: Cookie Panel ---
        input_box.add(Box.createVerticalStrut(8))
        input_box.add(JLabel("Cookies (optional) - Target: host (example.com), wildcard (*.example.com), "
                             "URL prefix (https://example.com/app) or * = all hosts"))

        cookie_row = Box.createHorizontalBox()
        cookie_row.add(JLabel("Target: "))
        self._cookie_target = JComboBox()
        self._cookie_target.setEditable(True)
        self._cookie_target.setPreferredSize(Dimension(260, 26))
        self._cookie_target.setMaximumSize(Dimension(320, 26))
        cookie_row.add(self._cookie_target)
        cookie_row.add(Box.createHorizontalStrut(5))
        cookie_row.add(JButton("Load Hosts", actionPerformed=self.load_hosts_into_combo))
        cookie_row.add(Box.createHorizontalStrut(10))
        cookie_row.add(JLabel("Cookie: "))
        self._cookie_value = JTextField(40)
        self._cookie_value.setMaximumSize(Dimension(2000, 26))
        self._cookie_value.setToolTipText("e.g. SESSIONID=abc123; token=xyz  (a leading 'Cookie:' is stripped automatically)")
        cookie_row.add(self._cookie_value)
        cookie_row.add(Box.createHorizontalStrut(5))
        cookie_row.add(JButton("Add", actionPerformed=self.add_cookie_rule))
        cookie_row.add(Box.createHorizontalStrut(5))
        cookie_row.add(JButton("Add to All Hosts", actionPerformed=self.add_cookie_all_hosts))
        input_box.add(cookie_row)

        self._cookie_model = DefaultTableModel(["Target", "Cookie"], 0)
        self._cookie_table = JTable(self._cookie_model)  # cells are editable by double-click
        self._cookie_table.getColumnModel().getColumn(0).setPreferredWidth(250)
        self._cookie_table.getColumnModel().getColumn(1).setPreferredWidth(600)
        cookie_scroll = JScrollPane(self._cookie_table)
        cookie_scroll.setPreferredSize(Dimension(800, 90))
        input_box.add(cookie_scroll)

        cookie_btn_row = Box.createHorizontalBox()
        cookie_btn_row.add(JButton("Remove Selected", actionPerformed=self.remove_cookie_rule))
        cookie_btn_row.add(Box.createHorizontalStrut(10))
        cookie_btn_row.add(JButton("Clear All Cookies", actionPerformed=self.clear_cookie_rules))
        input_box.add(cookie_btn_row)
        input_box.add(Box.createVerticalStrut(8))
        self._cookie_rules = []
        # --- End Cookie Panel ---

        # --- NEW: Path mode ---
        path_row = Box.createHorizontalBox()
        self._use_path_checkbox = JCheckBox("Test the path as entered  (untick = ignore the path and test '/' of each host)", True)
        path_row.add(self._use_path_checkbox)
        path_row.add(Box.createHorizontalGlue())
        input_box.add(path_row)
        input_box.add(Box.createVerticalStrut(8))

        # --- NEW: Button Panel with 3 Buttons ---
        button_panel = Box.createHorizontalBox()
        self._run_button = JButton("Run Scan", actionPerformed=self.start_scan)
        self._stop_button = JButton("Stop", actionPerformed=self.stop_scan)
        self._report_button = JButton("Report", actionPerformed=self.show_report)
        self._details_button = JButton("Show Details", actionPerformed=self.show_details)
        self._save_button = JButton("Save...", actionPerformed=self.show_save_options)
        
        # Disable report/details/stop buttons until scan is run
        self._stop_button.setEnabled(False)
        self._report_button.setEnabled(False)
        self._details_button.setEnabled(False)
        self._save_button.setEnabled(False)
        
        button_panel.add(self._run_button)
        button_panel.add(Box.createHorizontalStrut(10)) # Spacer
        button_panel.add(self._stop_button)
        button_panel.add(Box.createHorizontalStrut(10)) # Spacer
        button_panel.add(self._report_button)
        button_panel.add(Box.createHorizontalStrut(10)) # Spacer
        button_panel.add(self._details_button)
        button_panel.add(Box.createHorizontalStrut(10)) # Spacer
        button_panel.add(self._save_button)
        input_box.add(button_panel)
        # --- End NEW ---
        
        self._is_scanning = False
        
        input_panel.add(input_box, BorderLayout.CENTER)
        self._panel.setTopComponent(input_panel)

        # Bottom Panel (Results)
        results_panel = JPanel(BorderLayout(10, 10))
        results_box = Box.createVerticalBox()
        results_box.add(JLabel("Results:"))
        
        self._results_output = JEditorPane("text/html", "<html><body>Ready. Please enter URLs and click 'Run Scan'.</body></html>")
        self._results_output.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._results_output.setEditable(False)
        results_scroll_pane = JScrollPane(self._results_output)
        
        results_box.add(results_scroll_pane)
        
        results_panel.add(results_box, BorderLayout.CENTER)
        self._panel.setBottomComponent(results_panel)

        # --- NEW: Single URL Test tab ---
        self._single_running = False
        self._single_panel = self._build_single_url_panel()
        self._main_tabs = JTabbedPane()
        self._main_tabs.addTab("Bulk Scan", self._panel)
        self._main_tabs.addTab("Single URL Test", self._single_panel)

        callbacks.addSuiteTab(self)
        print("Missing Header Checker extension loaded.")

    def getTabCaption(self):
        return "Missing Headers"

    def getUiComponent(self):
        return self._main_tabs

    def make_request_with_timeout(self, http_service, request_bytes, timeout_seconds):
        """Helper to execute makeHttpRequest with a timeout."""
        result_holder = {"response": None, "exception": None}
        
        def target():
            try:
                result_holder["response"] = self._callbacks.makeHttpRequest(http_service, request_bytes)
            except Exception as e:
                result_holder["exception"] = e
                
        t = threading.Thread(target=target)
        t.start()
        t.join(timeout_seconds)
        
        if t.isAlive():
            # Thread is still running, meaning we timed out.
            # We cannot easily kill the thread in Jython/Java safely without deprecated methods,
            # so we abandon it.
            return None, "Connection failed (Timeout)"
        
        if result_holder["exception"]:
            return None, str(result_holder["exception"])
            
        return result_holder["response"], None

    # --- Cookie management -------------------------------------------------
    def _extract_hosts_from_input(self):
        """Return unique hostnames from the URL input box (keeps input order)."""
        hosts = []
        for line in self._url_input.getText().splitlines():
            for u in line.split(","):
                u = u.strip()
                if not u:
                    continue
                if not re.match(r"^https?://", u, re.I):
                    u = "https://" + u
                try:
                    h = urlparse.urlparse(u).hostname
                except Exception:
                    h = None
                if h and h not in hosts:
                    hosts.append(h)
        return hosts

    def load_hosts_into_combo(self, event):
        """Fill the Target drop-down with the hosts from the URL list."""
        current = self._cookie_target.getEditor().getItem()
        self._cookie_target.removeAllItems()
        for h in self._extract_hosts_from_input():
            self._cookie_target.addItem(h)
        if current:
            self._cookie_target.setSelectedItem(current)

    def _normalize_cookie(self, raw):
        """Strip a leading 'Cookie:', CR/LF (header injection) and trailing ';'."""
        if raw is None:
            return ""
        v = unicode(raw).replace("\r", "").replace("\n", "").strip()
        if v.lower().startswith("cookie:"):
            v = v[7:].strip()
        return v.rstrip(";").strip()

    def add_cookie_rule(self, event):
        item = self._cookie_target.getEditor().getItem()
        target = unicode(item).strip() if item else ""
        cookie = self._normalize_cookie(self._cookie_value.getText())
        if not target:
            JOptionPane.showMessageDialog(self._panel, "Please enter or select a Target (host / URL), or use 'Add to All Hosts'.")
            return
        if not cookie:
            JOptionPane.showMessageDialog(self._panel, "Please enter a cookie value, e.g. SESSIONID=abc123")
            return
        self._cookie_model.addRow([target, cookie])
        self._cookie_value.setText("")

    def add_cookie_all_hosts(self, event):
        cookie = self._normalize_cookie(self._cookie_value.getText())
        if not cookie:
            JOptionPane.showMessageDialog(self._panel, "Please enter a cookie value, e.g. SESSIONID=abc123")
            return
        self._cookie_model.addRow(["*", cookie])
        self._cookie_value.setText("")

    def remove_cookie_rule(self, event):
        if self._cookie_table.isEditing():
            self._cookie_table.getCellEditor().stopCellEditing()
        for r in sorted(list(self._cookie_table.getSelectedRows()), reverse=True):
            self._cookie_model.removeRow(r)

    def clear_cookie_rules(self, event):
        if self._cookie_table.isEditing():
            self._cookie_table.getCellEditor().stopCellEditing()
        self._cookie_model.setRowCount(0)

    def _snapshot_cookie_rules(self):
        """Copy table rows into a plain list (called on the Swing thread before scanning)."""
        if self._cookie_table.isEditing():
            self._cookie_table.getCellEditor().stopCellEditing()
        rules = []
        for i in range(self._cookie_model.getRowCount()):
            t = self._cookie_model.getValueAt(i, 0)
            c = self._cookie_model.getValueAt(i, 1)
            t = unicode(t).strip() if t else ""
            c = self._normalize_cookie(c)
            if t and c:
                rules.append((t, c))
        return rules

    @staticmethod
    def _default_port(scheme):
        return 443 if scheme == "https" else 80

    def _rule_matches(self, target, url_str):
        """Check whether a cookie rule target applies to the URL being requested."""
        t = target.strip().lower()
        if t == "*":
            return True
        up = urlparse.urlparse(url_str)
        u_host = (up.hostname or "").lower()
        u_port = up.port or self._default_port(up.scheme)

        # URL prefix rule: scheme + host + port must match, path is a prefix
        if t.startswith("http://") or t.startswith("https://"):
            tp = urlparse.urlparse(t)
            if tp.scheme != up.scheme.lower() or (tp.hostname or "") != u_host:
                return False
            if (tp.port or self._default_port(tp.scheme)) != u_port:
                return False
            t_path = tp.path or "/"
            u_path = (up.path or "/").lower()
            if t_path == "/" or u_path == t_path:
                return True
            return u_path.startswith(t_path.rstrip("/") + "/") or u_path.startswith(t_path)

        # Host rule (optionally host:port)
        t_port = None
        m = re.match(r"^(.*):(\d+)$", t)
        if m:
            t, t_port = m.group(1), int(m.group(2))
        if t_port is not None and t_port != u_port:
            return False
        if t.startswith("*."):
            base = t[2:]
            return u_host == base or u_host.endswith("." + base)
        return u_host == t

    def _cookies_for(self, url_str):
        """Combine all matching cookie rules into one Cookie header value."""
        values = []
        for target, cookie in self._cookie_rules:
            try:
                if self._rule_matches(target, url_str) and cookie not in values:
                    values.append(cookie)
            except Exception as e:
                print("Cookie rule error ({}): {}".format(target, e))
        return "; ".join(values)

    def _add_cookie_header(self, request_bytes, cookie_value):
        """Return a copy of the request with the Cookie header set/replaced."""
        req_info = self._helpers.analyzeRequest(request_bytes)
        new_headers = ArrayList()
        for h in req_info.getHeaders():
            if not h.lower().startswith("cookie:"):
                new_headers.add(h)
        new_headers.add("Cookie: " + cookie_value)
        body = request_bytes[req_info.getBodyOffset():]
        return self._helpers.buildHttpMessage(new_headers, body)
    # -------------------------------------------------------------------------

    # --- Button Action 1: Start Scan ---
    def start_scan(self, event):
        """Wrapper to run the scan in a new thread."""
        # Disable all buttons except Stop
        self._run_button.setEnabled(False)
        self._stop_button.setEnabled(True)
        self._report_button.setEnabled(False)
        self._details_button.setEnabled(False)
        self._save_button.setEnabled(False)
        
        self._run_button.setText("Scanning...")
        self._results_output.setText("<html><body>Starting scan...</body></html>")
        
        self._is_scanning = True
        
        # Clear old results
        self._last_scan_results = []
        self._first_example_data = None
        self._scan_lock = threading.Lock()

        # Take a snapshot of cookie rules (read on the Swing thread)
        self._cookie_rules = self._snapshot_cookie_rules()
        self._use_given_path = self._use_path_checkbox.isSelected()

        # Run the full scan
        thread = threading.Thread(target=self.scan_urls) 
        thread.start()

    def stop_scan(self, event):
        """Stops the running scan."""
        if self._is_scanning:
            self._is_scanning = False
            self._stop_button.setEnabled(False)
            self._results_output.setText("<html><body>Stopping scan... please wait for current request to finish.</body></html>")

    # --- Button Action 2: Show Report (Original Style) ---
    def show_report(self, event):
        """Shows the original report (summary table + example) from the last scan."""
        if not self._last_scan_results:
            self._results_output.setText("<html><body>No results to display. Please 'Run Scan' first.</body></html>")
            return
            
        report_html = self.generate_report_html(self._last_scan_results)
        self._results_output.setText(report_html)
        self._results_output.setCaretPosition(0)

    # --- Button Action 3: Show Details (Check.py Style) ---
    def show_details(self, event):
        """Shows detailed results (table per URL) from the last scan."""
        if not self._last_scan_results:
            self._results_output.setText("<html><body>No results to display. Please 'Run Scan' first.</body></html>")
            return
            
        details_html = self.generate_details_html(self._last_scan_results)
        self._results_output.setText(details_html)
        self._results_output.setCaretPosition(0)

    # --- Core Scan Logic (Runs in Thread) ---
    def process_single_url(self, original_url_str, results_summary):
        MAX_REDIRECTS = 5
        
        if not original_url_str:
            return
        
        # --- Protocol Guessing Logic ---
        targets_to_attempt = []
        lower_url = original_url_str.lower()
        if not lower_url.startswith("http://") and not lower_url.startswith("https://"):
            targets_to_attempt.append("https://" + original_url_str)
            targets_to_attempt.append("http://" + original_url_str)
        else:
            targets_to_attempt.append(original_url_str)

        response_to_analyze = None
        final_url_for_analysis = original_url_str
        header_details = {}
        scan_error_msg = None
        last_cookie_applied = False

        for attempt_url in targets_to_attempt:
            if not self._is_scanning: 
                return 
                
            current_url_str = attempt_url
            scan_error_msg = None 
            
            try:
                for redirect_count in range(MAX_REDIRECTS):
                    parsed_url = urlparse.urlparse(current_url_str)
                    host = parsed_url.hostname
                    port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
                    is_https = parsed_url.scheme == "https"
                    
                    path = parsed_url.path if parsed_url.path else "/"
                    if not path.startswith("/"):
                        path = "/" + path
                        
                    if parsed_url.query:
                        path = path + "?" + parsed_url.query

                    url_obj = URL(parsed_url.scheme, host, port, path)
                    request_bytes = self._helpers.buildHttpRequest(url_obj)

                    # --- NEW: attach matching cookies ---
                    cookie_header = self._cookies_for(current_url_str)
                    if cookie_header:
                        request_bytes = self._add_cookie_header(request_bytes, cookie_header)
                    last_cookie_applied = bool(cookie_header)

                    http_service = self._helpers.buildHttpService(host, port, is_https)
                    
                    # Make request with 60s timeout
                    response, err_msg = self.make_request_with_timeout(http_service, request_bytes, 60)
                    
                    if err_msg:
                        raise Exception(err_msg)
                    
                    if not response:
                        raise Exception("Failed to connect (response is null)")

                    response_info = self._helpers.analyzeResponse(response.getResponse())
                    status_code = response_info.getStatusCode()

                    if status_code >= 300 and status_code < 400:
                        location_header = None
                        for h in response_info.getHeaders():
                            if h.lower().startswith("location:"):
                                location_header = h.split(":", 1)[1].strip()
                                break
                        
                        if location_header:
                            current_url_str = urlparse.urljoin(current_url_str, location_header)
                            final_url_for_analysis = current_url_str
                            continue
                        else:
                            response_to_analyze = response
                            break 
                    else:
                        response_to_analyze = response
                        final_url_for_analysis = current_url_str 
                        break
                
                if response_to_analyze:
                    break 

            except Exception as e:
                scan_error_msg = str(e)
        
        if not response_to_analyze:
            error_text = "Error scanning URL"
            if scan_error_msg:
                error_text += ": " + scan_error_msg
            with self._scan_lock:
                results_summary.append((original_url_str, final_url_for_analysis, error_text, {}, None))
            return

        try:
            response_info = self._helpers.analyzeResponse(response_to_analyze.getResponse())
            headers = response_info.getHeaders()

            missing, header_details = self._analyze_headers(headers, final_url_for_analysis)
            header_details["_cookie_applied"] = last_cookie_applied

            missing_list_str = ", ".join(sorted(missing))
            if not missing_list_str:
                missing_list_str = "All required headers are present."
                
            # Store data for the first example
            example_data = None
            if missing:
                example_data = {
                    "url": original_url_str,
                    "final_url": final_url_for_analysis,
                    "headers": "\n".join(headers),
                    "missing": missing
                }
                with self._scan_lock:
                    if not self._first_example_data:
                        self._first_example_data = example_data
            
            with self._scan_lock:
                results_summary.append((original_url_str, final_url_for_analysis, missing_list_str, header_details, example_data))

        except Exception as e:
            import traceback
            print("Error scanning {}: {}".format(original_url_str, e))
            traceback.print_exc()
            with self._scan_lock:
                results_summary.append((original_url_str, original_url_str, "Error scanning URL", {}, None))

    def scan_urls(self):
        """
        The main scanning logic. Runs scan, saves results,
        and calls the UI update function.
        """
        lines = self._url_input.getText().splitlines()
        all_urls = []
        for line in lines:
            urls_on_line = [url.strip() for url in line.split(',')]
            all_urls.extend([url for url in urls_on_line if url])

        # Path mode: unticked = ignore the path and test '/' of each host (duplicates removed)
        if not getattr(self, "_use_given_path", True):
            root_urls = []
            for u in all_urls:
                r = self._to_root_url(u)
                if r and r not in root_urls:
                    root_urls.append(r)
            all_urls = root_urls

        if not all_urls:
            SwingUtilities.invokeLater(lambda: self.finish_scan_ui())
            return

        # results_summary will store tuples:
        # (original_url, final_url, missing_list_string, header_details_dict, first_example_data_dict)
        results_summary = []
        
        # Thread pool
        MAX_THREADS = 20
        executor = Executors.newFixedThreadPool(MAX_THREADS)

        for original_url_str in all_urls:
            if not self._is_scanning:
                break
            executor.submit(lambda url=original_url_str: self.process_single_url(url, results_summary))
            
        executor.shutdown()
        
        try:
            # Wait for all tasks to finish or user to stop
            while not executor.awaitTermination(1, TimeUnit.SECONDS):
                if not self._is_scanning:
                    executor.shutdownNow()
                    break
        except Exception as e:
             print("Executor exception: " + str(e))
        
        # Save results for buttons
        self._last_scan_results = results_summary
        
        # Update UI in Swing thread
        SwingUtilities.invokeLater(self.finish_scan_ui)

    # --- UI Update Helper (Runs in Swing Thread) ---
    def finish_scan_ui(self):
        """Safely updates the UI from the scan thread."""
        self._is_scanning = False # Ensure flag is off
        self._run_button.setEnabled(True)
        self._run_button.setText("Run Scan")
        self._stop_button.setEnabled(False)
        
        if self._last_scan_results:
            self._report_button.setEnabled(True)
            self._details_button.setEnabled(True)
            self._save_button.setEnabled(True)
            self._results_output.setText("<html><body>Scan complete (or stopped). Click 'Report' or 'Show Details' to view results.</body></html>")
        else:
            self._results_output.setText("<html><body>Scan complete. No URLs were processed.</body></html>")
            
        self._results_output.setCaretPosition(0)
        print("Scan complete.")

    # --- HTML Generator 1: Report (Summary + Example) ---
    def generate_report_html(self, results):
        """Generates the HTML for the main summary table + example."""
        report_html = ["<html><body style='font-family: Monospaced; font-size: 12px;'>"]
        
        # --- 1. Summary Table ---
        report_html.append("<h2>The following table provides the target hosts that HTTP security headers are missing.</h2>")
        report_html.append("<table border='1' cellpadding='5' cellspacing='0' style='border-collapse: collapse; font-size: 12px;'>")
        report_html.append("<tr style='background-color: #f0f0f0;'>")
        report_html.append("<th>URL</th>")
        report_html.append("<th>Missing HTTP Security Header</th>")
        report_html.append("</tr>")
        
        first_example_data = None

        for orig_url, final_url, missing_list, header_details, example_data in results:
            if "Timeout" in missing_list:
                continue

            report_html.append("<tr>")
            report_html.append("<td>{}</td>".format(cgi.escape(final_url)))
            
            color = "orange"
            if "Error" in missing_list:
                color = "red"
            elif "All" in missing_list:
                color = "green"
            
            report_html.append("<td style='color: {};'><b>{}</b></td>".format(color, cgi.escape(missing_list)))
            report_html.append("</tr>")
            
            # Find the first example with missing headers
            if not first_example_data and example_data:
                first_example_data = example_data

        report_html.append("</table>")
        report_html.append("<hr>")

        # --- 2. Example Section ---
        if first_example_data:
            report_html.append("<h2>The following HTTP response was analyzed and identified that the HTTP security headers are missing.</h2>")
            
            report_html.append("<p><b>Example URL:</b> {}</p>".format(cgi.escape(first_example_data["url"])))
            
            # --- BUG FIX: Normalize URLs before comparing ---
            orig_url_norm = first_example_data["url"].rstrip('/')
            final_url_norm = first_example_data["final_url"].rstrip('/')
            
            if orig_url_norm != final_url_norm:
                report_html.append("<p><b>Final URL Analyzed:</b> {}</p>".format(cgi.escape(first_example_data["final_url"])))
            # --- END BUG FIX ---
            
            report_html.append("<pre style='background-color: #eee; border: 1px solid #ccc; padding: 10px; word-wrap: break-word; white-space: pre-wrap;'>")
            report_html.append(cgi.escape(first_example_data["headers"]))
            report_html.append("</pre>")
            
            report_html.append("<p>The result points toward the fact that the following HTTP security headers are not properly configured.</p>")
            report_html.append("<ul>")
            for m in sorted(first_example_data["missing"]):
                report_html.append("<li>{}</li>".format(cgi.escape(m)))
            report_html.append("</ul>")

        elif not results:
             report_html.append("<p>No URLs were scanned.</p>")
        else:
            report_html.append("<p>No missing headers found in the scanned URLs.</p>")

        report_html.append("</body></html>")
        return "\n".join(report_html)

    # --- HTML Generator 2: Detailed View ---
    def generate_details_html(self, results):
        """Generates the HTML for the detailed analysis view (table per URL)."""
        report_html = ["<html><body style='font-family: Monospaced; font-size: 12px;'>"]
        report_html.append("<h2>Detailed Header Analysis</h2>")
        
        if not results:
            report_html.append("<p>No results to display. Run a scan first.</p>")
            report_html.append("</body></html>")
            return "\n".join(report_html)

        for orig_url, final_url, missing_list, header_details, example_data in results:
            report_html.append("<h3>Analysis for: {}</h3>".format(cgi.escape(orig_url)))
            
            # --- BUG FIX: Normalize URLs before comparing ---
            orig_url_norm = orig_url.rstrip('/')
            final_url_norm = final_url.rstrip('/')
            
            if orig_url_norm != final_url_norm:
                report_html.append("<p><b>Final URL:</b> {}</p>".format(cgi.escape(final_url)))
            # --- END BUG FIX ---
            
            if not header_details:
                if "Error" in missing_list or "Timeout" in missing_list:
                     report_html.append("<p style='color:red;'><b>Error: {}</b></p>".format(cgi.escape(missing_list)))
                else:
                    report_html.append("<p><i>No header data to display (scan may have failed).</i></p>")
                report_html.append("<br>")
                continue

            if header_details.get("_cookie_applied"):
                report_html.append("<p style='color:#336699;'><i>Authenticated request: cookie was sent with this request.</i></p>")

            report_html.append(self._render_header_table(header_details))
        report_html.append("</body></html>")
        return "\n".join(report_html)

    # --- Button Action 4: Save Options ---
    def show_save_options(self, event):
        """Shows a dialog to choose between saving a Summary Report (CSV) or Full Details (HTML)."""
        if not self._last_scan_results:
            return

        options = ["Summary Report (CSV)", "Full Result (HTML)"]
        choice = JOptionPane.showOptionDialog(
            self._panel,
            "Select the type of file to save:",
            "Save Options",
            JOptionPane.YES_NO_OPTION,
            JOptionPane.QUESTION_MESSAGE,
            None,
            options,
            options[0]
        )

        if choice == 0:
            self.save_summary_csv()
        elif choice == 1:
            self.save_details_html()

    def save_summary_csv(self):
        """
        Option 1: Save Report (CSV).
        Only includes domains where headers are actually missing.
        """
        import csv
        import StringIO
        
        # Filter results
        filtered_results = []
        for res in self._last_scan_results:
            # res structure: (orig_url, final_url, missing_list_str, details_dict, example_data)
            missing_str = res[2]
            
            # Logic: If "Error" or "All required" is in the string, it's not a "missing header" case for the report table.
            if "Error" in missing_str:
                continue
            if "All required headers are present" in missing_str:
                continue
                
            filtered_results.append(res)
            
        if not filtered_results:
            JOptionPane.showMessageDialog(self._panel, "No domains with missing headers found to export.")
            return

        # Generate CSV
        output = StringIO.StringIO()
        csv_writer = csv.writer(output, delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        csv_writer.writerow(['URL', 'Missing HTTP Security Headers'])
        
        for res in filtered_results:
            csv_writer.writerow([res[1], res[2]]) # Final URL, Missing List

        self._write_to_file("MissingHeader_Report.csv", output.getvalue())

    def save_details_html(self):
        """
        Option 2: Save Result (HTML).
        Saves the exact content of the 'Show Details' view.
        """
        html_content = self.generate_details_html(self._last_scan_results)
        self._write_to_file("Scan_Result_Details.html", html_content)

    def _write_to_file(self, default_name, content):
        """Helper to write content to a file chosen by the user."""
        chooser = JFileChooser()
        chooser.setSelectedFile(File(default_name))
        chooser.setDialogTitle("Save File")
        
        user_selection = chooser.showSaveDialog(self._panel)
        
        if user_selection == JFileChooser.APPROVE_OPTION:
            file_to_save = chooser.getSelectedFile()
            try:
                writer = BufferedWriter(FileWriter(file_to_save))
                writer.write(content)
                writer.close()
                print("File saved to: " + file_to_save.getAbsolutePath())
                
                SwingUtilities.invokeLater(lambda: self._results_output.setText(
                    "<html><body>"
                    "File successfully saved to:<br><b>" + file_to_save.getAbsolutePath() + "</b>"
                    "</body></html>"
                ))
            except Exception as e:
                import traceback
                traceback.print_exc()
                SwingUtilities.invokeLater(lambda: self._results_output.setText(
                    "<html><body>Error saving file: " + str(e) + "</body></html>"
                ))

    def _analyze_headers(self, headers, final_url):
        """
        Run every header check against a list of raw response header lines.
        Returns (missing_list, header_details_dict). Shared by Bulk Scan and Single URL Test.
        """
        header_details = {}
        present_headers_map = {}
        for h in headers:
            if ":" in h:
                parts = h.split(":", 1)
                present_headers_map[parts[0].strip().lower()] = parts[1].strip()

        missing = []
        final_url_scheme =urlparse.urlparse(final_url).scheme

        # 1. X-Content-Type-Options
        header_name_lower = "x-content-type-options"
        raw_value = present_headers_map.get(header_name_lower)
        status, note = _check_xcto_value(raw_value)
        header_details["X-Content-Type-Options"] = (status, raw_value or "", note)
        if status in ("Missing", "Misconfigured"):
            missing.append("X-Content-Type-Options" + (" (Misconfigured)" if status == "Misconfigured" else ""))

        # 2. Referrer-Policy
        header_name_lower = "referrer-policy"
        if header_name_lower not in present_headers_map:
            missing.append("Referrer-Policy")
            header_details["Referrer-Policy"] = ("Missing", "", "")
        else:
            header_details["Referrer-Policy"] = ("Present", present_headers_map[header_name_lower], "")

        # 3. Permissions-Policy
        header_name_lower = "permissions-policy"
        if header_name_lower not in present_headers_map:
            missing.append("Permissions-Policy")
            header_details["Permissions-Policy"] = ("Missing", "", "")
        else:
            header_details["Permissions-Policy"] = ("Present", present_headers_map[header_name_lower], "")

        # 4. Strict-Transport-Security
        header_name_lower = "strict-transport-security"
        if final_url_scheme == "https":
            raw_value = present_headers_map.get(header_name_lower)
            status, note = _check_hsts_value(raw_value)
            header_details["Strict-Transport-Security"] = (status, raw_value or "", note)
            if status in ("Missing", "Misconfigured"):
                missing.append("Strict-Transport-Security" + (" (Misconfigured)" if status == "Misconfigured" else ""))
        else:
            header_details["Strict-Transport-Security"] = ("N/A (HTTP)", "", "HSTS only applies to HTTPS responses")

        # 5. CSP / XFO Logic
        csp_raw = present_headers_map.get("content-security-policy")
        csp_status, csp_note = _check_csp_value(csp_raw)
        header_details["Content-Security-Policy"] = (csp_status, csp_raw or "", csp_note)
        if csp_status in ("Missing", "Misconfigured"):
            missing.append("Content-Security-Policy" + (" (Misconfigured)" if csp_status == "Misconfigured" else ""))

        has_frame_ancestors = bool(csp_raw) and "frame-ancestors" in csp_raw.lower()
        xfo_raw = present_headers_map.get("x-frame-options")
        if xfo_raw is None and has_frame_ancestors:
            header_details["X-Frame-Options"] = ("N/A (Covered by CSP)", "", "'frame-ancestors' directive present in CSP")
        else:
            xfo_status, xfo_note = _check_xfo_value(xfo_raw)
            header_details["X-Frame-Options"] = (xfo_status, xfo_raw or "", xfo_note)
            if xfo_status in ("Missing", "Misconfigured"):
                missing.append("X-Frame-Options" + (" (Misconfigured)" if xfo_status == "Misconfigured" else ""))

        # 6. X-XSS-Protection (deprecated - absence is fine, presence must be '0')
        xxss_raw = present_headers_map.get("x-xss-protection")
        xxss_status, xxss_note = _check_xxss_value(xxss_raw)
        header_details["X-XSS-Protection"] = (xxss_status, xxss_raw or "", xxss_note)
        if xxss_status == "Misconfigured":
            missing.append("X-XSS-Protection (Misconfigured)")

        # 7. Access-Control-Allow-Methods (only meaningful if server returned it)
        acam_raw = present_headers_map.get("access-control-allow-methods")
        acam_status, acam_note = _check_cors_methods_value(acam_raw)
        header_details["Access-Control-Allow-Methods"] = (acam_status, acam_raw or "", acam_note)
        if acam_status == "Misconfigured":
            missing.append("Access-Control-Allow-Methods (Misconfigured)")

        # 8. Cache-Control (+ Pragma / Expires / ETag as supporting evidence)
        cache_status, cache_note = _check_cache_control_value(present_headers_map)
        header_details["Cache-Control"] = (cache_status, present_headers_map.get("cache-control", ""), cache_note)
        if cache_status in ("Missing", "Misconfigured"):
            missing.append("Cache-Control" + (" (Misconfigured)" if cache_status == "Misconfigured" else ""))

        return missing, header_details

    def _render_header_table(self, header_details):
        """HTML table of the per-header results (used by Show Details and Single URL Test)."""
        out = []
        out.append("<table border='1' cellpadding='5' cellspacing='0' style='border-collapse: collapse; font-size: 12px;'>")
        out.append("<tr style='background-color: #f0f0f0;'>")
        out.append("<th>Header Name</th>")
        out.append("<th>Status</th>")
        out.append("<th>Value</th>")
        out.append("<th>Note</th>")
        out.append("</tr>")

        # Loop through the headers in our defined order
        for header_name_in_order in HEADERS_TO_CHECK:
            if header_name_in_order in header_details:
                status, value, note = header_details[header_name_in_order]

                color = "black"
                if status == "Missing":
                    color = "red"
                elif status == "Misconfigured":
                    color = "orange"
                elif status == "Present":
                    color = "green"
                elif "N/A" in status:
                    color = "gray"

                out.append("<tr>")
                out.append(u"<td>{}</td>".format(cgi.escape(header_name_in_order)))
                out.append(u"<td style='color: {};'><b>{}</b></td>".format(color, cgi.escape(status)))
                out.append(u"<td>{}</td>".format(cgi.escape(value)))
                out.append(u"<td>{}</td>".format(cgi.escape(note) if note else ""))
                out.append("</tr>")

        out.append("</table>")
        return u"\n".join(out)

    # --- Path mode helper (Bulk Scan) ---------------------------------------
    def _to_root_url(self, url_str):
        """'google.com/api?x=1' -> 'google.com/', 'https://a.com:8443/app' -> 'https://a.com:8443/'."""
        u = url_str.strip()
        if not u:
            return ""
        if re.match(r"^https?://", u, re.I):
            p = urlparse.urlparse(u)
            if not p.netloc:
                return u
            return p.scheme + "://" + p.netloc + "/"
        return re.split(r"[/?#]", u, 1)[0] + "/"

    # =========================================================================
    # Single URL Test tab
    # =========================================================================
    def _build_single_url_panel(self):
        panel = JPanel(BorderLayout(10, 10))
        form = Box.createVerticalBox()

        def add_row(label_text, components):
            row = Box.createHorizontalBox()
            row.setAlignmentX(0.0)
            label = JLabel(label_text)
            label.setPreferredSize(Dimension(120, 26))
            label.setMinimumSize(Dimension(120, 26))
            label.setMaximumSize(Dimension(120, 26))
            row.add(label)
            first = True
            for c in components:
                if not first:
                    row.add(Box.createHorizontalStrut(8))
                row.add(c)
                first = False
            form.add(row)
            form.add(Box.createVerticalStrut(6))

        intro = JLabel("Test one exact URL / path. The request is sent exactly as entered and the result is shown below.")
        intro.setAlignmentX(0.0)
        form.add(intro)
        form.add(Box.createVerticalStrut(8))

        # Row 1: method + URL + button
        self._single_method = JComboBox()
        self._single_method.addItem("GET")
        self._single_method.addItem("POST")
        self._single_method.setPreferredSize(Dimension(80, 26))
        self._single_method.setMaximumSize(Dimension(80, 26))
        self._single_url = JTextField(60, actionPerformed=self.start_single_test)
        self._single_url.setMaximumSize(Dimension(4000, 26))
        self._single_url.setToolTipText("e.g. https://example.com/api/v1/users?id=1  (no scheme = try https, then http)")
        self._single_button = JButton("Test URL", actionPerformed=self.start_single_test)
        add_row("URL:", [self._single_method, self._single_url, self._single_button])

        # Row 2: cookie
        self._single_cookie = JTextField(60)
        self._single_cookie.setMaximumSize(Dimension(4000, 26))
        self._single_cookie.setToolTipText("Optional. e.g. SESSIONID=abc123; token=xyz")
        add_row("Cookie:", [self._single_cookie])

        # Row 3: token
        self._single_token = JTextField(60)
        self._single_token.setMaximumSize(Dimension(4000, 26))
        self._single_token.setToolTipText("Optional. Sent as 'Authorization'. A bare token becomes 'Bearer <token>'; "
                                          "'Basic xxx' / 'Bearer xxx' are sent as typed")
        add_row("Token:", [self._single_token])

        # Row 4: options
        self._single_follow = JCheckBox("Follow redirects", False)
        self._single_follow.setToolTipText("Unticked = analyse the response of this exact path, even if it is a 3xx redirect")
        self._single_ctype = JComboBox()
        self._single_ctype.setEditable(True)
        self._single_ctype.addItem("application/json")
        self._single_ctype.addItem("application/x-www-form-urlencoded")
        self._single_ctype.addItem("text/plain")
        self._single_ctype.setPreferredSize(Dimension(280, 26))
        self._single_ctype.setMaximumSize(Dimension(320, 26))
        add_row("Options:", [self._single_follow, JLabel("   POST Content-Type:"), self._single_ctype, Box.createHorizontalGlue()])

        # Row 5: POST body
        self._single_body = JTextArea(4, 60)
        self._single_body.setFont(Font("Monospaced", Font.PLAIN, 12))
        body_scroll = JScrollPane(self._single_body)
        body_scroll.setPreferredSize(Dimension(800, 80))
        body_scroll.setMaximumSize(Dimension(4000, 120))
        add_row("POST body:", [body_scroll])

        # Body / Content-Type only apply to POST
        self._single_method.addActionListener(_CallbackActionListener(self.on_single_method_changed))
        self.on_single_method_changed(None)

        panel.add(form, BorderLayout.NORTH)

        self._single_output = JEditorPane("text/html", "<html><body>Enter a URL and click 'Test URL'.</body></html>")
        self._single_output.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._single_output.setEditable(False)
        panel.add(JScrollPane(self._single_output), BorderLayout.CENTER)
        return panel

    def on_single_method_changed(self, event):
        is_post = unicode(self._single_method.getSelectedItem()) == u"POST"
        self._single_body.setEnabled(is_post)
        self._single_ctype.setEnabled(is_post)

    def _normalize_token(self, raw):
        """Turn the Token field into an Authorization header value."""
        if raw is None:
            return ""
        v = unicode(raw).replace("\r", "").replace("\n", "").strip()
        if v.lower().startswith("authorization:"):
            v = v[14:].strip()
        if not v:
            return ""
        if " " not in v:
            v = "Bearer " + v
        return v

    def start_single_test(self, event):
        """Read the form (Swing thread) and run the request in the background."""
        if self._single_running:
            return
        url = unicode(self._single_url.getText() or "").strip()
        if not url:
            JOptionPane.showMessageDialog(self._single_panel, "Please enter a URL to test.")
            return
        method = unicode(self._single_method.getSelectedItem())
        cookie = self._normalize_cookie(self._single_cookie.getText())
        auth = self._normalize_token(self._single_token.getText())
        follow = self._single_follow.isSelected()
        ctype_item = self._single_ctype.getEditor().getItem()
        ctype = unicode(ctype_item).replace("\r", "").replace("\n", "").strip() if ctype_item else ""
        body = unicode(self._single_body.getText() or "") if method == u"POST" else u""

        self._single_running = True
        self._single_button.setEnabled(False)
        self._single_button.setText("Testing...")
        self._single_output.setText(u"<html><body>Sending {} request to {} ...</body></html>".format(
            cgi.escape(method), cgi.escape(url)))

        t = threading.Thread(target=lambda: self._run_single_test(url, method, cookie, auth, ctype, body, follow))
        t.start()

    def _build_raw_request(self, method, host, port, is_https, path, cookie, auth, ctype, body):
        """Build a raw HTTP/1.1 request (Content-Length is added by Burp)."""
        host_header = host
        if port != (443 if is_https else 80):
            host_header = "{}:{}".format(host, port)
        headers = ArrayList()
        headers.add(u"{} {} HTTP/1.1".format(method, path))
        headers.add(u"Host: " + host_header)
        headers.add("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
        headers.add("Accept: */*")
        headers.add("Accept-Language: en-US,en;q=0.9")
        headers.add("Connection: close")
        if cookie:
            headers.add(u"Cookie: " + cookie)
        if auth:
            headers.add(u"Authorization: " + auth)
        body_bytes = None
        if method == "POST":
            if ctype:
                headers.add(u"Content-Type: " + ctype)
            body_bytes = JString(body or u"").getBytes("UTF-8")
        return self._helpers.buildHttpMessage(headers, body_bytes)

    def _single_request_chain(self, start_url, method, cookie, auth, ctype, body, follow):
        """Send the request (optionally following redirects) and return a result dict."""
        MAX_REDIRECTS = 5
        current = start_url
        cur_method = method
        cur_body = body
        sp = urlparse.urlparse(start_url)
        start_host = (sp.hostname or "").lower()
        start_https = sp.scheme.lower() == "https"
        hops = []

        for i in range(MAX_REDIRECTS + 1):
            p = urlparse.urlparse(current)
            scheme = (p.scheme or "").lower()
            host = p.hostname
            if scheme not in ("http", "https") or not host:
                raise Exception("Invalid URL: " + current)
            is_https = scheme == "https"
            port = p.port or (443 if is_https else 80)
            path = p.path if p.path else "/"
            if not path.startswith("/"):
                path = "/" + path
            if p.query:
                path = path + "?" + p.query
            path = path.replace(" ", "%20")

            # Credentials only go to the host the user typed (and never https -> http)
            send_auth = host.lower() == start_host and not (start_https and not is_https)
            request_bytes = self._build_raw_request(
                cur_method, host, port, is_https, path,
                cookie if send_auth else "", auth if send_auth else "", ctype, cur_body)

            http_service = self._helpers.buildHttpService(host, port, is_https)
            response, err_msg = self.make_request_with_timeout(http_service, request_bytes, 60)
            if err_msg:
                raise Exception(err_msg)
            if not response or response.getResponse() is None:
                raise Exception("Failed to connect (no response)")

            response_info = self._helpers.analyzeResponse(response.getResponse())
            status_code = response_info.getStatusCode()
            headers = [unicode(h) for h in response_info.getHeaders()]
            hops.append((cur_method, current, status_code))

            if follow and status_code in (301, 302, 303, 307, 308) and i < MAX_REDIRECTS:
                location = None
                for h in headers:
                    if h.lower().startswith("location:"):
                        location = h.split(":", 1)[1].strip()
                        break
                if location:
                    current = urlparse.urljoin(current, location)
                    if status_code in (301, 302, 303) and cur_method != "GET":
                        cur_method = "GET"   # same as a browser
                        cur_body = u""
                    continue

            return {
                "method": cur_method,
                "url": current,
                "status": status_code,
                "headers": headers,
                "hops": hops,
                "cookie_sent": bool(cookie) and send_auth,
                "auth_sent": bool(auth) and send_auth,
            }
        raise Exception("Too many redirects")

    def _run_single_test(self, url_input, method, cookie, auth, ctype, body, follow):
        """Background thread: send the request, analyse it, and push the HTML to the UI."""
        try:
            targets = []
            lower_url = url_input.lower()
            if not lower_url.startswith("http://") and not lower_url.startswith("https://"):
                targets.append("https://" + url_input)
                targets.append("http://" + url_input)
            else:
                targets.append(url_input)

            result = None
            last_error = None
            for attempt in targets:
                try:
                    result = self._single_request_chain(attempt, method, cookie, auth, ctype, body, follow)
                    break
                except Exception as e:
                    last_error = unicode(e)

            if result is None:
                html = u"<html><body><p style='color:red;'><b>Error testing {}: {}</b></p></body></html>".format(
                    cgi.escape(url_input), cgi.escape(last_error or "unknown error"))
            else:
                missing, header_details = self._analyze_headers(result["headers"], result["url"])
                html = self._generate_single_html(result, missing, header_details, follow)
        except Exception as e:
            import traceback
            traceback.print_exc()
            html = u"<html><body><p style='color:red;'><b>Error: {}</b></p></body></html>".format(cgi.escape(unicode(e)))

        SwingUtilities.invokeLater(lambda: self._finish_single_test(html))

    def _finish_single_test(self, html):
        self._single_running = False
        self._single_button.setEnabled(True)
        self._single_button.setText("Test URL")
        self._single_output.setText(html)
        self._single_output.setCaretPosition(0)

    def _generate_single_html(self, result, missing, header_details, follow):
        status = result["status"]
        out = [u"<html><body style='font-family: Monospaced; font-size: 12px;'>"]
        out.append(u"<h2>Result for: {} {}</h2>".format(cgi.escape(result["method"]), cgi.escape(result["url"])))

        status_color = "green"
        if status >= 400:
            status_color = "red"
        elif status >= 300:
            status_color = "orange"
        out.append(u"<p><b>HTTP status:</b> <span style='color:{};'><b>{}</b></span></p>".format(status_color, status))

        if len(result["hops"]) > 1:
            out.append("<p><b>Redirect chain:</b></p><ol>")
            for hop_method, hop_url, hop_status in result["hops"]:
                out.append(u"<li>{} {} &rarr; {}</li>".format(cgi.escape(hop_method), cgi.escape(hop_url), hop_status))
            out.append("</ol>")
        elif 300 <= status < 400 and not follow:
            out.append("<p style='color:gray;'><i>This path answered with a redirect and it was analysed as-is. "
                       "Tick 'Follow redirects' to analyse the final page instead.</i></p>")

        sent = []
        if result["cookie_sent"]:
            sent.append("Cookie")
        if result["auth_sent"]:
            sent.append("Authorization")
        if sent:
            out.append(u"<p style='color:#336699;'><i>Authenticated request: {} header sent.</i></p>".format(" + ".join(sent)))

        if missing:
            out.append(u"<p style='color:orange;'><b>{} header(s) missing or misconfigured:</b></p><ul>".format(len(missing)))
            for m in sorted(missing):
                out.append(u"<li>{}</li>".format(cgi.escape(m)))
            out.append("</ul>")
        else:
            out.append("<p style='color:green;'><b>All required headers are present.</b></p>")

        out.append(self._render_header_table(header_details))

        out.append("<h3>Response headers</h3>")
        out.append("<pre style='background-color: #eee; border: 1px solid #ccc; padding: 10px; word-wrap: break-word; white-space: pre-wrap;'>")
        out.append(cgi.escape(u"\n".join(result["headers"])))
        out.append("</pre>")
        out.append("</body></html>")
        return u"\n".join(out)
