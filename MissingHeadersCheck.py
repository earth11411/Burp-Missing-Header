# -*- coding: utf-8 -*-
from burp import IBurpExtender, ITab
from javax.swing import (JPanel, JTextArea, JButton, JScrollPane,
                         Box, JLabel, JSplitPane, JEditorPane, JFileChooser, JOptionPane,
                         JTable, JComboBox, JTextField, JCheckBox, JTabbedPane,
                         JProgressBar, BorderFactory, UIManager)
from javax.swing import SwingUtilities
from javax.swing.table import DefaultTableModel
from javax.swing.border import EmptyBorder
from javax.swing.event import DocumentListener
from java.awt import (Font, BorderLayout, Dimension, GridBagLayout, GridBagConstraints,
                      Insets, FlowLayout, GridLayout)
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

# --- Test profiles (Web / API) ---------------------------------------------
# Headers that only matter when a browser RENDERS the response (HTML pages).
# Under the API profile they are reported as "N/A (API)" and never counted as findings.
# Still assessed for APIs: Strict-Transport-Security, X-Content-Type-Options,
# Cache-Control and Access-Control-Allow-Methods.
API_NOT_APPLICABLE = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Permissions-Policy",
    "Referrer-Policy",
]
API_NA_NOTE = "Not assessed under the API profile (browser-rendering header; the response is data, not a page)"

API_CONTENT_TYPES = ("text/plain", "text/csv", "application/x-ndjson", "application/graphql",
                     "application/x-protobuf", "application/protobuf")

def _detect_profile(content_type):
    """Guess 'Web' or 'API' from the response Content-Type. Returns (profile, reason)."""
    ct = (content_type or "").split(";")[0].strip().lower()
    if not ct:
        return ("Web", "auto: no Content-Type header, defaulted to Web")
    if ct in ("text/html", "application/xhtml+xml") or ct.startswith("image/"):
        return ("Web", "auto-detected from Content-Type: " + ct)
    if "json" in ct or "xml" in ct or ct in API_CONTENT_TYPES or ct.startswith("application/grpc"):
        return ("API", "auto-detected from Content-Type: " + ct)
    return ("Web", "auto: Content-Type '" + ct + "' is not a known API type, defaulted to Web")

def _resolve_profile(choice, content_type):
    """choice is 'Auto', 'Web' or 'API' (from the drop-down)."""
    if choice in ("Web", "API"):
        return (choice, "selected manually")
    return _detect_profile(content_type)

class _CallbackActionListener(ActionListener):
    """Explicit ActionListener wrapper (JComboBox already has its own actionPerformed method,
    so Jython's 'component.actionPerformed = fn' shortcut cannot be used on it)."""
    def __init__(self, callback):
        self._callback = callback

    def actionPerformed(self, event):
        self._callback(event)

class _CallbackDocumentListener(DocumentListener):
    """Calls callback() whenever the text of a document changes."""
    def __init__(self, callback):
        self._callback = callback

    def insertUpdate(self, event):
        self._callback()

    def removeUpdate(self, event):
        self._callback()

    def changedUpdate(self, event):
        self._callback()

class BurpExtender(IBurpExtender, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Missing Header Checker")
        
        # --- NEW: Store last scan results ---
        self._last_scan_results = []

        # --- Create GUI (see the 'UI construction' section) ---
        self._build_ui()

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
        if self._count_urls() == 0:
            self._status_label.setText("Add at least one URL in '1. Targets' first.")
            self._url_input.requestFocusInWindow()
            return
        # Disable all buttons except Stop
        self._run_button.setEnabled(False)
        self._stop_button.setEnabled(True)
        self._report_button.setEnabled(False)
        self._details_button.setEnabled(False)
        self._save_button.setEnabled(False)
        
        self._run_button.setText("Scanning...")
        self._set_html(self._results_output, "<html><body>Starting scan...</body></html>")
        
        self._is_scanning = True
        
        self._scan_stopped = False
        self._scan_done = 0
        self._progress.setValue(0)
        self._progress.setString("")
        self._status_label.setText("Starting...")

        # Clear old results
        self._last_scan_results = []
        self._first_example_data = None
        self._scan_lock = threading.Lock()

        # Take a snapshot of cookie rules (read on the Swing thread)
        self._cookie_rules = self._snapshot_cookie_rules()
        self._use_given_path = self._use_path_checkbox.isSelected()
        self._include_optional = self._optional_checkbox.isSelected()
        self._profile_choice = unicode(self._profile_combo.getSelectedItem())

        # Run the full scan
        thread = threading.Thread(target=self.scan_urls) 
        thread.start()

    def stop_scan(self, event):
        """Stops the running scan."""
        if self._is_scanning:
            self._is_scanning = False
            self._scan_stopped = True
            self._stop_button.setEnabled(False)
            self._status_label.setText("Stopping...")
            self._set_html(self._results_output, "<html><body>Stopping scan... please wait for current request to finish.</body></html>")

    # --- Button Action 2: Show Report (Original Style) ---
    def show_report(self, event):
        """Shows the original report (summary table + example) from the last scan."""
        if not self._last_scan_results:
            self._set_html(self._results_output, "<html><body>No results to display. Please 'Run Scan' first.</body></html>")
            return
            
        report_html = self.generate_report_html(self._last_scan_results)
        self._set_html(self._results_output, report_html)

    # --- Button Action 3: Show Details (Check.py Style) ---
    def show_details(self, event):
        """Shows detailed results (table per URL) from the last scan."""
        if not self._last_scan_results:
            self._set_html(self._results_output, "<html><body>No results to display. Please 'Run Scan' first.</body></html>")
            return
            
        details_html = self.generate_details_html(self._last_scan_results)
        self._set_html(self._results_output, details_html)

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

            missing, header_details = self._analyze_headers(headers, final_url_for_analysis,
                                                            getattr(self, "_include_optional", False),
                                                            getattr(self, "_profile_choice", "Auto"))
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
        
        total = len(all_urls)

        # Thread pool
        MAX_THREADS = 20
        executor = Executors.newFixedThreadPool(MAX_THREADS)

        for original_url_str in all_urls:
            if not self._is_scanning:
                break
            executor.submit(lambda url=original_url_str: self._scan_task(url, results_summary, total))
            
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
        
        results = self._last_scan_results
        if results:
            self._report_button.setEnabled(True)
            self._details_button.setEnabled(True)
            self._save_button.setEnabled(True)

            errors = len([r for r in results if "Error" in r[2]])
            clean = len([r for r in results if "All required headers are present" in r[2]])
            findings = len(results) - errors - clean
            self._progress.setMaximum(max(len(results), 1))
            self._progress.setValue(len(results))
            self._progress.setString("{} done".format(len(results)))
            self._status_label.setText("{}: {} URL{} - {} with findings, {} OK, {} error{}".format(
                "Stopped" if self._scan_stopped else "Done", len(results), "" if len(results) == 1 else "s",
                findings, clean, errors, "" if errors == 1 else "s"))
            self.show_report(None)      # open the report straight away
        else:
            self._progress.setValue(0)
            self._progress.setString("")
            self._status_label.setText("Stopped" if self._scan_stopped else "No URLs were processed")
            self._set_html(self._results_output, "<html><body>No URLs were processed.</body></html>")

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
            
            report_html.append("<p><b>URL:</b> {}</p>".format(cgi.escape(first_example_data["final_url"])))
            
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

            report_html.append(self._profile_line(header_details))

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
                
                SwingUtilities.invokeLater(lambda: self._set_html(self._results_output, 
                    "<html><body>"
                    "File successfully saved to:<br><b>" + file_to_save.getAbsolutePath() + "</b>"
                    "</body></html>"
                ))
            except Exception as e:
                import traceback
                traceback.print_exc()
                SwingUtilities.invokeLater(lambda: self._set_html(self._results_output, 
                    "<html><body>Error saving file: " + str(e) + "</body></html>"
                ))

    def _analyze_headers(self, headers, final_url, include_optional=True, profile_choice="Auto"):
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

        # 2. Referrer-Policy (optional - only when the checkbox is ticked)
        header_name_lower = "referrer-policy"
        if not include_optional:
            pass
        elif header_name_lower not in present_headers_map:
            missing.append("Referrer-Policy")
            header_details["Referrer-Policy"] = ("Missing", "", "")
        else:
            header_details["Referrer-Policy"] = ("Present", present_headers_map[header_name_lower], "")

        # 3. Permissions-Policy (optional - only when the checkbox is ticked)
        header_name_lower = "permissions-policy"
        if not include_optional:
            pass
        elif header_name_lower not in present_headers_map:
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

        # 9. Profile: under 'API', browser-rendering headers are not findings
        profile, profile_reason = _resolve_profile(profile_choice, present_headers_map.get("content-type"))
        header_details["_profile"] = profile
        header_details["_profile_reason"] = profile_reason
        if profile == "API":
            for name in API_NOT_APPLICABLE:
                if name in header_details:
                    header_details[name] = ("N/A (API)", header_details[name][1], API_NA_NOTE)
            missing = [m for m in missing if m.split(" (")[0] not in API_NOT_APPLICABLE]

        return missing, header_details

    def _make_profile_combo(self):
        combo = JComboBox()
        for item in ("Auto", "Web", "API"):
            combo.addItem(item)
        combo.setPreferredSize(Dimension(80, 26))
        combo.setMaximumSize(Dimension(80, 26))
        combo.setToolTipText("Auto = API when the response Content-Type is JSON/XML/plain text, otherwise Web. "
                             "API skips CSP, X-Frame-Options, X-XSS-Protection, Permissions-Policy and Referrer-Policy")
        return combo

    def _profile_line(self, header_details):
        profile = header_details.get("_profile")
        if not profile:
            return ""
        line = u"<p><b>Profile:</b> {} <span style='color:gray;'>({})</span></p>".format(
            cgi.escape(profile), cgi.escape(header_details.get("_profile_reason", "")))
        if profile == "API":
            line += (u"<p style='color:gray;'><i>API profile: assessed Strict-Transport-Security, X-Content-Type-Options, "
                     u"Cache-Control and Access-Control-Allow-Methods. Browser-rendering headers are marked N/A (API).</i></p>")
        return line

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
    # =========================================================================
    # UI construction
    # =========================================================================
    def _build_ui(self):
        self._is_scanning = False
        self._scan_stopped = False
        self._single_running = False
        self._cookie_rules = []
        self._panel = self._build_bulk_panel()
        self._single_panel = self._build_single_url_panel()
        self._main_tabs = JTabbedPane()
        self._main_tabs.addTab("Bulk Scan", self._panel)
        self._main_tabs.addTab("Single URL Test", self._single_panel)

    # --- small UI helpers ----------------------------------------------------
    def _section(self, title, component):
        """Wrap a component in a titled, padded box."""
        box = JPanel(BorderLayout())
        box.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createTitledBorder(title), EmptyBorder(4, 8, 8, 8)))
        box.add(component, BorderLayout.CENTER)
        return box

    def _hint(self, text):
        """Secondary (muted) helper text."""
        label = JLabel(text)
        color = UIManager.getColor("Label.disabledForeground")
        if color is not None:
            label.setForeground(color)
        return label

    def _gbc(self, x, y, width=1, weightx=0.0, anchor=None):
        c = GridBagConstraints()
        c.gridx = x
        c.gridy = y
        c.gridwidth = width
        c.weightx = weightx
        c.fill = GridBagConstraints.HORIZONTAL
        c.anchor = GridBagConstraints.WEST if anchor is None else anchor
        c.insets = Insets(3, 4, 3, 4)
        return c

    def _flow(self, components, align=None, hgap=8):
        row = JPanel(FlowLayout(FlowLayout.LEFT if align is None else align, hgap, 0))
        for c in components:
            row.add(c)
        return row

    def _primary(self, button):
        """Make the main action button stand out."""
        f = button.getFont()
        if f is not None:
            button.setFont(f.deriveFont(Font.BOLD))
        return button

    def _is_dark_theme(self):
        c = UIManager.getColor("Panel.background")
        if c is None:
            return False
        return (0.299 * c.getRed() + 0.587 * c.getGreen() + 0.114 * c.getBlue()) < 128

    def _make_html_pane(self, message):
        pane = JEditorPane()
        pane.setContentType("text/html")
        pane.setEditable(False)
        # Use the UI font / text colour of the current Burp theme for the page body
        pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, True)
        font = UIManager.getFont("Label.font")
        if font is not None:
            pane.setFont(font)
        pane.setBorder(EmptyBorder(6, 10, 6, 10))
        self._set_html(pane, "<html><body>" + message + "</body></html>")
        return pane

    def _set_html(self, pane, html):
        """
        Show report HTML on screen using colours that are readable in both the
        light and the dark Burp theme. Saved files keep the original (light) styling.
        """
        if self._is_dark_theme():
            pal = {"red": "#ff6b68", "orange": "#ffb454", "green": "#73c77a", "gray": "#9da0a2",
                   "black": "#dddddd", "blue": "#6fa8dc", "th": "#45494a", "pre": "#2b2b2b", "line": "#5e6060"}
        else:
            pal = {"red": "#c62828", "orange": "#b85c00", "green": "#2e7d32", "gray": "#6b6b6b",
                   "black": "#000000", "blue": "#2f5f8f", "th": "#e6e9ed", "pre": "#f4f5f7", "line": "#c8ccd0"}
        h = unicode(html)
        h = h.replace("font-family: Monospaced; font-size: 12px;", "")
        h = h.replace(" font-size: 12px;", "")
        h = re.sub(r"(?<!-)color:\s*(red|orange|green|gray|black)\b", lambda m: "color: " + pal[m.group(1)], h)
        h = h.replace("#336699", pal["blue"])
        h = h.replace("background-color: #f0f0f0", "background-color: " + pal["th"])
        h = h.replace("background-color: #eee; border: 1px solid #ccc",
                      "background-color: {}; border: 1px solid {}".format(pal["pre"], pal["line"]))

        # Thin grid lines instead of Swing's heavy default table borders
        bg = pane.getBackground()
        bg_hex = "#ffffff" if bg is None else "#%02x%02x%02x" % (bg.getRed(), bg.getGreen(), bg.getBlue())
        h = re.sub(r"<table border='1' cellpadding='5' cellspacing='0'[^>]*>",
                   "<table border='0' cellpadding='6' cellspacing='1' bgcolor='{}'>".format(pal["line"]), h)
        h = h.replace("<td", "<td bgcolor='{}'".format(bg_hex))
        # Raw header block: a shaded box (a styled <pre> renders badly in Swing)
        h = re.sub(r"<pre style='[^']*'>\s*",
                   "<table border='0' cellpadding='10' cellspacing='0' width='100%'><tr><td bgcolor='{}'><pre>".format(pal["pre"]), h)
        h = h.replace("</pre>", "</pre></td></tr></table>")
        pane.setText(h)
        pane.setCaretPosition(0)

    # --- Bulk Scan tab ---------------------------------------------------------
    def _build_bulk_panel(self):
        # 1. Targets
        targets = JPanel(BorderLayout(0, 6))
        targets.add(self._hint("One URL per line (commas also work). No scheme = https is tried first, then http."),
                    BorderLayout.NORTH)
        self._url_input = JTextArea(8, 40)
        self._url_input.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._url_input.getDocument().addDocumentListener(_CallbackDocumentListener(self._update_url_count))
        targets.add(JScrollPane(self._url_input), BorderLayout.CENTER)
        targets_footer = JPanel(BorderLayout())
        self._url_count_label = self._hint("0 URLs")
        targets_footer.add(self._url_count_label, BorderLayout.WEST)
        targets_footer.add(JButton("Clear", actionPerformed=self.clear_urls), BorderLayout.EAST)
        targets.add(targets_footer, BorderLayout.SOUTH)

        # 2. Cookies
        cookies = JPanel(BorderLayout(0, 6))
        cookie_form = JPanel(GridBagLayout())
        self._cookie_target = JComboBox()
        self._cookie_target.setEditable(True)
        self._cookie_target.setToolTipText("host (example.com), wildcard (*.example.com), host:port, "
                                           "URL prefix (https://example.com/app) or * for every host")
        load_hosts = JButton("Load Hosts", actionPerformed=self.load_hosts_into_combo)
        load_hosts.setToolTipText("Fill the list with the hosts from the Targets box")
        self._cookie_value = JTextField(20, actionPerformed=self.add_cookie_rule)
        self._cookie_value.setToolTipText("e.g. SESSIONID=abc123; token=xyz  (a leading 'Cookie:' is stripped automatically)")
        cookie_form.add(JLabel("Apply to"), self._gbc(0, 0))
        cookie_form.add(self._cookie_target, self._gbc(1, 0, 1, 1.0))
        cookie_form.add(load_hosts, self._gbc(2, 0))
        cookie_form.add(JLabel("Cookie"), self._gbc(0, 1))
        cookie_form.add(self._cookie_value, self._gbc(1, 1, 2, 1.0))
        cookie_form.add(self._flow([JButton("Add", actionPerformed=self.add_cookie_rule),
                                    JButton("Add to All Hosts", actionPerformed=self.add_cookie_all_hosts)], None, 6),
                        self._gbc(1, 2, 2, 1.0))
        cookies.add(cookie_form, BorderLayout.NORTH)

        self._cookie_model = DefaultTableModel(["Target", "Cookie"], 0)
        self._cookie_table = JTable(self._cookie_model)  # cells are editable by double-click
        self._cookie_table.getColumnModel().getColumn(0).setPreferredWidth(160)
        self._cookie_table.getColumnModel().getColumn(1).setPreferredWidth(320)
        cookie_scroll = JScrollPane(self._cookie_table)
        cookie_scroll.setPreferredSize(Dimension(300, 70))
        cookies.add(cookie_scroll, BorderLayout.CENTER)
        cookies_footer = JPanel(BorderLayout())
        cookies_footer.add(self._hint("Double-click a cell to edit it."), BorderLayout.WEST)
        cookies_footer.add(self._flow([JButton("Remove Selected", actionPerformed=self.remove_cookie_rule),
                                       JButton("Clear All", actionPerformed=self.clear_cookie_rules)], FlowLayout.RIGHT, 6),
                           BorderLayout.EAST)
        cookies.add(cookies_footer, BorderLayout.SOUTH)

        inputs = JPanel(GridLayout(1, 2, 10, 0))
        inputs.add(self._section("1. Targets", targets))
        inputs.add(self._section("2. Cookies (optional)", cookies))

        # 3. Options
        self._use_path_checkbox = JCheckBox("Test the path as entered", True)
        self._use_path_checkbox.setToolTipText("Ticked: each URL is requested with its own path. "
                                               "Unticked: the path is ignored and only '/' of each host is tested (duplicate hosts are merged)")
        self._optional_checkbox = JCheckBox("Also test Permissions-Policy and Referrer-Policy", False)
        self._profile_combo = self._make_profile_combo()
        options = self._flow([self._use_path_checkbox, self._optional_checkbox,
                              JLabel("   Profile"), self._profile_combo], None, 12)

        # Action bar
        self._run_button = self._primary(JButton("Run Scan", actionPerformed=self.start_scan))
        self._stop_button = JButton("Stop", actionPerformed=self.stop_scan)
        self._report_button = JButton("Report", actionPerformed=self.show_report)
        self._report_button.setToolTipText("Summary table + one example response (report wording)")
        self._details_button = JButton("Details", actionPerformed=self.show_details)
        self._details_button.setToolTipText("Every header check for every URL")
        self._save_button = JButton("Save...", actionPerformed=self.show_save_options)
        self._stop_button.setEnabled(False)
        self._report_button.setEnabled(False)
        self._details_button.setEnabled(False)
        self._save_button.setEnabled(False)

        self._progress = JProgressBar(0, 100)
        self._progress.setStringPainted(True)
        self._progress.setString("")
        self._progress.setPreferredSize(Dimension(200, 22))
        self._status_label = JLabel("Ready")
        progress_row = JPanel(BorderLayout(10, 0))
        progress_row.add(self._progress, BorderLayout.WEST)
        progress_row.add(self._status_label, BorderLayout.CENTER)

        actions = JPanel(BorderLayout(12, 0))
        actions.add(self._flow([self._run_button, self._stop_button], None, 6), BorderLayout.WEST)
        actions.add(progress_row, BorderLayout.CENTER)
        actions.add(self._flow([JLabel("View"), self._report_button, self._details_button, self._save_button],
                               FlowLayout.RIGHT, 6), BorderLayout.EAST)

        footer = JPanel(BorderLayout(0, 8))
        footer.add(self._section("3. Options", options), BorderLayout.NORTH)
        footer.add(actions, BorderLayout.SOUTH)

        top = JPanel(BorderLayout(0, 8))
        top.setBorder(EmptyBorder(10, 10, 8, 10))
        top.add(inputs, BorderLayout.CENTER)
        top.add(footer, BorderLayout.SOUTH)

        # Results
        self._results_output = self._make_html_pane("Add your targets above, then click <b>Run Scan</b>. "
                                                    "The report opens here automatically when the scan finishes.")
        results = JPanel(BorderLayout())
        results.setBorder(EmptyBorder(0, 10, 10, 10))
        results.add(JScrollPane(self._results_output), BorderLayout.CENTER)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, top, results)
        split.setResizeWeight(0.0)       # extra space goes to the results
        split.setContinuousLayout(True)
        split.setBorder(None)
        return split

    def _count_urls(self):
        n = 0
        for line in self._url_input.getText().splitlines():
            n += len([u for u in line.split(",") if u.strip()])
        return n

    def _update_url_count(self):
        n = self._count_urls()
        self._url_count_label.setText("{} URL{}".format(n, "" if n == 1 else "s"))

    def clear_urls(self, event):
        self._url_input.setText("")
        self._url_input.requestFocusInWindow()

    def _scan_task(self, url, results_summary, total):
        """One URL of a bulk scan + progress update."""
        try:
            self.process_single_url(url, results_summary)
        finally:
            with self._scan_lock:
                self._scan_done += 1
                done = self._scan_done
            SwingUtilities.invokeLater(lambda: self._update_progress(done, total))

    def _update_progress(self, done, total):
        if not self._is_scanning:
            return
        self._progress.setMaximum(max(total, 1))
        self._progress.setValue(done)
        self._progress.setString("{} / {}".format(done, total))
        self._status_label.setText("Scanning... {} of {} done".format(done, total))

    # --- Single URL Test tab ---------------------------------------------------
    def _build_single_url_panel(self):
        form = JPanel(GridBagLayout())

        # Row 0: method + URL + button
        self._single_method = JComboBox()
        self._single_method.addItem("GET")
        self._single_method.addItem("POST")
        self._single_url = JTextField(40, actionPerformed=self.start_single_test)
        self._single_url.setToolTipText("e.g. https://example.com/api/v1/users?id=1  (no scheme = try https, then http). Press Enter to test")
        self._single_button = self._primary(JButton("Test URL", actionPerformed=self.start_single_test))
        form.add(JLabel("URL"), self._gbc(0, 0))
        form.add(self._single_method, self._gbc(1, 0))
        form.add(self._single_url, self._gbc(2, 0, 1, 1.0))
        self._single_stop_button = JButton("Stop", actionPerformed=self.stop_single_test)
        self._single_stop_button.setEnabled(False)
        self._single_stop_button.setToolTipText("Cancel the running test")
        form.add(self._single_button, self._gbc(3, 0))
        form.add(self._single_stop_button, self._gbc(4, 0))

        # Row 1-3: credentials
        self._single_cookie = JTextField(40, actionPerformed=self.start_single_test)
        self._single_cookie.setToolTipText("Optional. e.g. SESSIONID=abc123; token=xyz")
        self._single_token = JTextField(40, actionPerformed=self.start_single_test)
        self._single_token.setToolTipText("Optional. Sent as 'Authorization'. A bare token becomes 'Bearer <token>'; "
                                          "'Basic xxx' / 'Bearer xxx' are sent as typed")
        form.add(JLabel("Cookie"), self._gbc(0, 1))
        form.add(self._single_cookie, self._gbc(1, 1, 4, 1.0))
        form.add(JLabel("Token"), self._gbc(0, 2))
        form.add(self._single_token, self._gbc(1, 2, 4, 1.0))
        form.add(self._hint("Cookie and Token are optional. The token is sent as the Authorization header "
                            "(a bare token becomes 'Bearer <token>')."), self._gbc(1, 3, 4, 1.0))

        # Row 4: POST body (only shown for POST)
        self._single_ctype = JComboBox()
        self._single_ctype.setEditable(True)
        self._single_ctype.addItem("application/json")
        self._single_ctype.addItem("application/x-www-form-urlencoded")
        self._single_ctype.addItem("text/plain")
        self._single_body = JTextArea(4, 40)
        self._single_body.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._single_body_panel = JPanel(BorderLayout(0, 4))
        self._single_body_panel.add(self._flow([JLabel("Content-Type"), self._single_ctype], None, 6), BorderLayout.NORTH)
        self._single_body_panel.add(JScrollPane(self._single_body), BorderLayout.CENTER)
        self._single_body_label = JLabel("POST body")
        form.add(self._single_body_label, self._gbc(0, 4, 1, 0.0, GridBagConstraints.NORTHWEST))
        form.add(self._single_body_panel, self._gbc(1, 4, 4, 1.0))

        # Row 5: options
        self._single_follow = JCheckBox("Follow redirects", False)
        self._single_follow.setToolTipText("Unticked = analyse the response of this exact path, even if it is a 3xx redirect")
        self._single_optional = JCheckBox("Also test Permissions-Policy and Referrer-Policy", False)
        self._single_profile = self._make_profile_combo()
        form.add(JLabel("Options"), self._gbc(0, 5))
        form.add(self._flow([self._single_follow, self._single_optional, JLabel("   Profile"), self._single_profile], None, 12),
                 self._gbc(1, 5, 4, 1.0))

        self._single_form = form
        self._single_method.addActionListener(_CallbackActionListener(self.on_single_method_changed))
        self.on_single_method_changed(None)

        self._single_output = self._make_html_pane("Enter one URL above and click <b>Test URL</b> (or press Enter). "
                                                   "The exact path you type is requested and the result is shown here.")

        panel = JPanel(BorderLayout(0, 8))
        panel.setBorder(EmptyBorder(10, 10, 10, 10))
        panel.add(self._section("Request", form), BorderLayout.NORTH)
        panel.add(JScrollPane(self._single_output), BorderLayout.CENTER)
        return panel

    def on_single_method_changed(self, event):
        """The body / Content-Type inputs only exist for POST."""
        is_post = unicode(self._single_method.getSelectedItem()) == u"POST"
        self._single_body_label.setVisible(is_post)
        self._single_body_panel.setVisible(is_post)
        self._single_form.revalidate()
        self._single_form.repaint()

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
        include_optional = self._single_optional.isSelected()
        profile_choice = unicode(self._single_profile.getSelectedItem())
        ctype_item = self._single_ctype.getEditor().getItem()
        ctype = unicode(ctype_item).replace("\r", "").replace("\n", "").strip() if ctype_item else ""
        body = unicode(self._single_body.getText() or "") if method == u"POST" else u""

        self._single_running = True
        self._single_run_id = getattr(self, "_single_run_id", 0) + 1
        run_id = self._single_run_id
        self._single_stop_button.setEnabled(True)
        self._single_button.setEnabled(False)
        self._single_button.setText("Testing...")
        self._set_html(self._single_output, u"<html><body>Sending {} request to {} ...</body></html>".format(
            cgi.escape(method), cgi.escape(url)))

        t = threading.Thread(target=lambda: self._run_single_test(url, method, cookie, auth, ctype, body, follow, include_optional, profile_choice, run_id))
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

    def _single_request_chain(self, start_url, method, cookie, auth, ctype, body, follow, run_id=None):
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
            if run_id is not None and run_id != self._single_run_id:
                raise Exception("Stopped")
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

    def _run_single_test(self, url_input, method, cookie, auth, ctype, body, follow, include_optional=False, profile_choice="Auto", run_id=0):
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
                if run_id != self._single_run_id:
                    return      # stopped by the user
                try:
                    result = self._single_request_chain(attempt, method, cookie, auth, ctype, body, follow, run_id)
                    break
                except Exception as e:
                    last_error = unicode(e)

            if result is None:
                html = u"<html><body><p style='color:red;'><b>Error testing {}: {}</b></p></body></html>".format(
                    cgi.escape(url_input), cgi.escape(last_error or "unknown error"))
            else:
                missing, header_details = self._analyze_headers(result["headers"], result["url"], include_optional, profile_choice)
                html = self._generate_single_html(result, missing, header_details, follow)
        except Exception as e:
            import traceback
            traceback.print_exc()
            html = u"<html><body><p style='color:red;'><b>Error: {}</b></p></body></html>".format(cgi.escape(unicode(e)))

        SwingUtilities.invokeLater(lambda: self._finish_single_test(html, run_id))

    def stop_single_test(self, event):
        """Cancel the running test: the UI is released at once and a late response is ignored."""
        if not self._single_running:
            return
        self._single_run_id += 1        # invalidates the running test
        self._finish_single_test("<html><body><p style='color:gray;'><b>Stopped.</b> The test was cancelled.</p></body></html>",
                                 self._single_run_id)

    def _finish_single_test(self, html, run_id=None):
        if run_id is not None and run_id != getattr(self, "_single_run_id", run_id):
            return      # result of a test that was stopped
        self._single_running = False
        self._single_stop_button.setEnabled(False)
        self._single_button.setEnabled(True)
        self._single_button.setText("Test URL")
        self._set_html(self._single_output, html)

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

        out.append(self._profile_line(header_details))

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
