(function () {
  "use strict";
  var M = window.SEG.matrix, AWS = window.SEG.aws;
  var R = {};
  M.results.forEach(function (r) { R[r.trial_id] = r; });
  var ZONES = M.policy.zones;
  var ROWS = ["APP", "STG", "DAT"];
  var COLS = [["DAT", "db"], ["DAT", "admin"], ["DAT", "cache"], ["DAT", "files"], ["APP", "web"], ["STG", "web"]];
  var STATE = {
    established: ["st--established", "Connection established"],
    blocked_corroborated: ["st--blocked", "Blocked, corroborated"],
    indeterminate: ["st--indeterminate", "Inconclusive"],
    not_tested: ["st--untested", "Not tested"]
  };
  var CA = { allowed: "Allowed by configuration", blocked: "Blocked by configuration", unknown: "Unknown: incomplete or unsupported model" };
  var VERDICT = { conforms: "Conforms to policy", violation: "Policy violation", "legitimate path blocked": "Legitimate path blocked", inconclusive: "Inconclusive" };

  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function $(id) { return document.getElementById(id); }
  function cellById(id) { return M.cells.filter(function (c) { return c.cell_id === id; })[0]; }
  function cellFor(src, zone, svc) { return cellById(src + ">" + zone + ":" + svc); }
  function portOf(zone, svc) { var c = M.cells.filter(function (x) { return x.target_zone === zone && x.target_service === svc; })[0]; return c ? c.target_port : ""; }
  function day(iso) { var d = new Date(iso); return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); }
  function time(iso) { return iso.slice(11, 19) + " UTC"; }

  // header
  var versions = {};
  M.results.forEach(function (r) { versions[r.run] = r.config_version; });
  $("hd-run").textContent = day(M.meta.executed_utc);
  $("hd-versions").textContent = Object.keys(versions).map(function (k) { return k + " " + versions[k].slice(0, 12); }).join(", ");
  $("hd-trials").textContent = M.results.length + " trials run, " + M.cells.filter(function (c) { return !c.trials.length; }).length + " locations not tested";

  function cellSummary(c) {
    if (!c.trials.length) return { viol: false, text: "Not tested: " + c.not_tested_reason };
    var trs = c.trials.map(function (t) { return R[t]; });
    var viol = trs.filter(function (r) { return r.assessment.verdict === "violation"; });
    var last = trs[trs.length - 1];
    if (viol.length && last.assessment.verdict !== "violation") return { viol: true, text: "Violation in " + viol[0].run + ", retest conforms in " + last.run };
    return { viol: viol.length > 0, text: VERDICT[last.assessment.verdict] };
  }

  // rack: aisles are source zones (columns), bins are destination services (rows)
  var rack = $("rack");
  var SHORT = { established: "Established", blocked_corroborated: "Blocked, corroborated", indeterminate: "Inconclusive", not_tested: "Not tested" };
  var html = '<div class="rack__corner" style="grid-row:1;grid-column:1"><span>From zone</span><span>To service</span></div>';
  COLS.forEach(function (col, i) {
    var start = i === 0 || COLS[i - 1][0] !== col[0];
    html += '<div class="bin' + (start ? " is-zonestart" : "") + '" style="grid-row:' + (i + 2) + ';grid-column:1" role="rowheader" data-svc="' + col[1] + '"><span class="bin__zone">' + col[0] + '</span><span class="bin__svc">' + col[1] + '</span><span class="bin__port">tcp/' + portOf(col[0], col[1]) + "</span></div>";
  });
  ROWS.forEach(function (src, si) {
    var gc = si + 2;
    html += '<div class="aisle" role="columnheader" style="grid-row:1;grid-column:' + gc + '"><span class="aisle__sign">' + src + '</span><span class="aisle__name">' + esc(ZONES[src].name) + ' zone</span><span class="aisle__cidr">' + ZONES[src].cidr + "</span></div>";
    COLS.forEach(function (col, i) {
      var start = i === 0 || COLS[i - 1][0] !== col[0];
      var cls = "loc" + (start ? " is-zonestart" : "");
      var pos = ' style="grid-row:' + (i + 2) + ';grid-column:' + gc + '"';
      if (col[0] === src) { html += '<div class="' + cls + ' is-same"' + pos + ' data-svc="' + col[1] + '" aria-hidden="true"><span>same zone</span></div>'; return; }
      var c = cellFor(src, col[0], col[1]);
      var s = cellSummary(c);
      var inner = '<span class="loc__mcol">to ' + col[0] + " " + col[1] + ", tcp/" + c.target_port + "</span>";
      if (c.trials.length) {
        c.trials.forEach(function (t) { var r = R[t]; inner += '<span class="loc__line"><span class="run">' + r.run + '</span><span class="st ' + STATE[r.observed.state][0] + '" aria-hidden="true"></span>' + SHORT[r.observed.state] + '<span class="tid">' + t + "</span></span>"; });
      } else {
        inner += '<span class="loc__line"><span class="run"></span><span class="st st--untested" aria-hidden="true"></span>Not tested</span>';
      }
      inner += '<span class="loc__verdict">' + esc(c.trials.length ? s.text : c.not_tested_reason) + "</span>";
      html += '<button type="button" role="gridcell"' + pos + ' class="' + cls + (s.viol ? " is-violation" : "") + '" data-cell="' + esc(c.cell_id) + '" data-svc="' + col[1] + '" aria-selected="false" aria-label="' + esc(src + " to " + col[0] + " " + col[1] + ": " + s.text) + '">' + inner + "</button>";
    });
  });
  rack.innerHTML = html;

  // selection
  var sel = { cell: "APP>DAT:admin", trial: "T-02" };
  function select(cellId, trialId, fromUser) {
    var c = cellById(cellId);
    if (!c) return;
    sel.cell = cellId;
    sel.trial = trialId && c.trials.indexOf(trialId) >= 0 ? trialId : (c.trials[0] || null);
    Array.prototype.forEach.call(rack.querySelectorAll(".loc[data-cell]"), function (b) { b.setAttribute("aria-selected", b.getAttribute("data-cell") === cellId ? "true" : "false"); });
    renderSlip(c);
    renderReport(c);
    if (fromUser) history.replaceState(null, "", "#" + encodeURIComponent(cellId) + (sel.trial ? "/" + sel.trial : ""));
  }
  rack.addEventListener("click", function (e) {
    var b = e.target.closest(".loc[data-cell]");
    if (!b) return;
    select(b.getAttribute("data-cell"), null, true);
    if (window.matchMedia("(max-width: 1100px)").matches) $("slip").scrollIntoView({ behavior: "smooth", block: "start" });
  });

  // "db" for the database service on host db, "db admin" for the admin port on host db
  function target(c) { return c.target_node + (c.target_service !== c.target_node ? " " + c.target_service : ""); }
  function field(label, body, extra) { return '<div class="field' + (extra || "") + '"><dt>' + label + "</dt><dd>" + body + "</dd></div>"; }
  function conds(list) { return '<ul class="conds">' + list.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>"; }

  function renderSlip(c) {
    var s = $("slip");
    var head = '<div class="slip__head"><div class="slip__code">' + esc(c.cell_id) + '</div><h3 class="slip__title">' + esc(ZONES[c.source_zone].name) + " to " + esc(target(c)) + ", tcp/" + c.target_port + "</h3></div>";
    if (!c.trials.length) {
      s.innerHTML = head + '<dl class="fields">' +
        field("Policy", '<span class="big">' + esc(c.policy.id) + ": " + esc(c.policy.decision) + "</span><br>" + esc(c.policy.text)) +
        field("Configuration analysis", "Not computed for an untested location in the lab register.") +
        field("Observed result", '<span class="big">Not tested</span><br>' + esc(c.not_tested_reason) + ". The reverse direction is not used to fill it.") +
        field("Assessment", "Not assessed") +
        field("Evidence", "None: no trial was run.") + "</dl>";
      return;
    }
    var tabs = c.trials.length > 1 ? '<div class="slip__tabs" role="tablist">' + c.trials.map(function (t) {
      var r = R[t];
      return '<button type="button" role="tab" data-trial="' + t + '" aria-selected="' + (t === sel.trial) + '">' + t + ", " + (r.run === "R1" ? "as found" : "after the fix") + "</button>";
    }).join("") + "</div>" : "";
    var r = R[sel.trial];
    var ev = r.evidence.links.map(function (l) { return '<li><a href="' + esc(l.href) + '" target="_blank" rel="noopener">' + esc(l.name) + "</a></li>"; }).join("");
    var agree = r.config_and_observation_agree === null ? "Configuration and observation cannot be compared (observation inconclusive)." :
      (r.config_and_observation_agree ? "Configuration and observation agree." : "Configuration and observation disagree.");
    var a = r.assessment;
    s.innerHTML = head + tabs + '<dl class="fields">' +
      field("Policy", '<span class="big">' + esc(r.policy.id) + ": " + esc(r.policy.decision) + "</span><br>" + esc(r.policy.text)) +
      field("Configuration analysis", '<span class="big">' + CA[r.configuration_analysis.verdict] + "</span>" + conds(r.configuration_analysis.conditions) + '<span class="id">ruleset ' + r.config_version + "</span>") +
      field("Observed result", '<span class="big">' + STATE[r.observed.state][1] + "</span><br>" + esc(r.observed.summary) + ".") +
      field("Assessment", '<span class="big">' + VERDICT[a.verdict] + "</span>" + (a.severity ? ", severity " + esc(a.severity) : "") + "<br>" + agree, a.verdict === "violation" ? " is-violation" : "") +
      field("Evidence", '<span class="id">' + r.evidence.id + " · " + esc(r.evidence.dir) + '</span><ul class="files">' + ev + "</ul>") +
      '</dl><div class="slip__foot">Trial <span class="id">' + r.trial_id + "</span>, " + esc(r.source.node) + " " + r.source.ip + " to " + esc(r.target.node) + " " + r.target.ip + ", started " + time(r.observed.started_utc) + ".</div>";
  }
  $("slip").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-trial]");
    if (!b) return;
    sel.trial = b.getAttribute("data-trial");
    var c = cellById(sel.cell);
    renderSlip(c); renderReport(c);
    history.replaceState(null, "", "#" + encodeURIComponent(sel.cell) + "/" + sel.trial);
  });

  function row(h, body, margin) { return '<div class="rp-row"><div><h4>' + h + "</h4>" + body + '</div><div class="margin">' + (margin || "") + "</div></div>"; }

  function renderReport(c) {
    var page = $("report-page");
    if (!c.trials.length) {
      page.innerHTML = "<h3>" + esc(ZONES[c.source_zone].name) + " zone to " + esc(target(c)) + ", tcp/" + c.target_port + ": not tested</h3>" +
        '<p class="rp-ref">Location <span class="id">' + esc(c.cell_id) + "</span></p>" +
        row("Scope", "<p>No trial was run for this location (" + esc(c.not_tested_reason) + "). The register leaves it empty rather than inferring it from another direction or another zone.</p>", "") +
        row("Policy checked", "<p>" + esc(c.policy.id) + " (" + esc(c.policy.decision) + "): " + esc(c.policy.text) + "</p>", "");
      return;
    }
    // the entry is written for the trial selected in the slip; the other trials of the location follow it
    var trs = c.trials.map(function (t) { return R[t]; });
    var r = R[sel.trial] || trs[0];
    var idx = trs.indexOf(r);
    var later = trs.slice(idx + 1), earlier = trs.slice(0, idx);
    var a = r.assessment;
    var tname = esc(target(c));
    var title = a.verdict === "violation"
      ? tname + ", tcp/" + r.port + ", reachable from the " + esc(ZONES[r.source.zone].name.toLowerCase()) + " zone"
      : esc(ZONES[r.source.zone].name) + " zone to " + tname + ", tcp/" + r.port + ": " + VERDICT[a.verdict].toLowerCase();
    var sevLine = a.severity
      ? '<p><span class="sev sev--viol">Severity: ' + esc(a.severity) + ".</span> " + esc(a.severity_reason) + "</p>"
      : "<p>No severity: " + VERDICT[a.verdict].toLowerCase() + "." + (a.severity_reason ? " " + esc(a.severity_reason) : "") + "</p>";
    var evFiles = function (x) { return "<ul>" + x.evidence.links.map(function (l) { return '<li><a href="' + esc(l.href) + '" target="_blank" rel="noopener" class="id">' + esc(x.evidence.id + "/" + l.name) + "</a></li>"; }).join("") + "</ul>"; };
    var line = function (x) { return "Trial <span class=\"id\">" + x.trial_id + "</span> on ruleset <span class=\"id\">" + x.config_version.slice(0, 12) + "</span> (" + esc(x.run_label) + "): " + STATE[x.observed.state][1].toLowerCase() + ". " + esc(x.observed.summary) + ". " + VERDICT[x.assessment.verdict] + "."; };
    var evLine = function (x) { return '<p class="rp-files">' + x.evidence.links.map(function (l) { return '<a href="' + esc(l.href) + '" target="_blank" rel="noopener" class="id">' + esc(x.evidence.id + "/" + l.name) + "</a>"; }).join(" · ") + "</p>"; };
    var retest = later.length
      ? later.map(function (x) { return "<p>" + line(x) + "</p>" + evLine(x); }).join("")
      : (earlier.length ? "<p>This trial is the retest. Earlier at this location:</p>" + earlier.map(function (x) { return "<p>" + line(x) + "</p>" + evLine(x); }).join("") : "<p>No retest recorded for this location.</p>");
    var lastRun = trs[trs.length - 1].run;
    var legit = trs.some(function (x) { return x.assessment.verdict === "violation"; })
      ? M.results.filter(function (x) { return x.run === lastRun && x.source.zone === r.source.zone && x.target.node === r.target.node && x.port !== r.port; })[0] : null;
    if (legit) retest += "<p>The permitted path on the same host, trial <span class=\"id\">" + legit.trial_id + "</span> to tcp/" + legit.port + ": " + STATE[legit.observed.state][1].toLowerCase() + ", " + VERDICT[legit.assessment.verdict].toLowerCase() + ".</p>" + evLine(legit);
    var agreeTxt = r.config_and_observation_agree === null ? "The observation does not settle what the configuration says."
      : (r.config_and_observation_agree ? "The configuration and the observation agree" + (a.verdict === "violation" ? ", and the policy still forbids the path: the finding comes from the policy, not from a mismatch." : ".") : "The configuration and the observation disagree.");
    var nist = a.verdict === "violation"
      ? 'NIST SP 800-115 §3.3, checks for firewall rulesets: “Each rule is still required” and “Rules enforce least privilege access, such as specifying only required IP addresses and ports”. Its example, given for router access lists: “rules that were added for temporary purposes are removed as soon as they are no longer needed”.'
      : "Severity is set by the tester and motivated; it is not derived from an open port.";
    page.innerHTML = "<h3>" + title + "</h3>" +
      '<p class="rp-ref">Location <span class="id">' + esc(c.cell_id) + "</span>, entry for trial <span class=\"id\">" + r.trial_id + "</span>" + (trs.length > 1 ? " (location trials " + c.trials.map(function (t) { return '<span class="id">' + t + "</span>"; }).join(", ") + ")" : "") + "</p>" +
      row("Scope and starting point", "<p>Source " + esc(r.source.node) + " (" + r.source.ip + ") in the " + esc(ZONES[r.source.zone].name.toLowerCase()) + " zone; target " + esc(r.target.node) + " (" + r.target.ip + ") in the " + esc(ZONES[r.target.zone].name.toLowerCase()) + " zone; TCP port " + r.port + ", initiated by the source.</p>", "One source node, one port, one direction.") +
      row("Executed, access level", "<p>" + day(r.observed.started_utc) + ", " + time(r.observed.started_utc) + ", run " + r.run + " (" + esc(r.run_label) + "). " + esc(M.meta.access_level) + ".</p>", '<span class="id">' + esc(M.meta.kernel) + "</span><br><span class=\"id\">" + esc(M.meta.iptables) + "</span>") +
      row("Policy checked", "<p>" + esc(r.policy.id) + " (" + esc(r.policy.decision) + "): " + esc(r.policy.text) + "</p>", "Policy file kept apart from the configuration it is checked against.") +
      row("Configuration analysis", "<p>" + CA[r.configuration_analysis.verdict] + " on ruleset <span class=\"id\">" + r.config_version.slice(0, 12) + "</span>, decided by:</p><ul>" + r.configuration_analysis.conditions.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>", "NIST SP 800-115 §3.3 Ruleset Review") +
      row("Procedure and result", "<p>One TCP connection attempt with a " + r.observed.timeout_s + "&#8239;s timeout, firewall counters read before and after, then a control attempt from the firewall to the same port. Result: " + STATE[r.observed.state][1].toLowerCase() + ". " + esc(r.observed.summary) + ". No payload was sent, no login was attempted and no data was read.</p>" + evFiles(r), "NIST SP 800-115 §4.2 Network Port and Service Identification") +
      row("Interpretation", "<p>" + VERDICT[a.verdict] + ". " + agreeTxt + "</p>" + sevLine, nist) +
      (a.remediation ? row("Remediation", "<p>" + esc(a.remediation) + "</p>", "") : "") +
      row("Retest", retest, later.length || earlier.length ? "Same source, target and port, new ruleset version." : "") +
      row("Lateral movement", '<p class="rp-np">Not performed.</p><p>Initial identity: network position on ' + esc(r.source.node) + ", no credentials. Action attempted: none. Result: none.</p>", "NIST SP 800-115 §5.2.1 Penetration Testing Phases") +
      row("Privilege escalation", '<p class="rp-np">Not performed.</p><p>Initial identity: network position on ' + esc(r.source.node) + ", no credentials. Action attempted: none. Result: none.</p>", "") +
      row("Limits", "<p>A completed handshake shows that a path is open, not that the service behind it can be used. The result says nothing about other source nodes in the zone, about the reverse direction, or about other ports.</p>", "NIST SP 800-115 §8.2 Reporting");
  }

  // filter
  var filter = document.querySelector(".filter");
  filter.addEventListener("click", function (e) {
    var b = e.target.closest("button[data-svc]");
    if (!b) return;
    var v = b.getAttribute("data-svc");
    Array.prototype.forEach.call(filter.querySelectorAll("button"), function (x) { x.setAttribute("aria-pressed", x === b ? "true" : "false"); });
    Array.prototype.forEach.call(rack.querySelectorAll("[data-svc]"), function (el) {
      el.classList.toggle("is-hidden", v !== "all" && el.getAttribute("data-svc") !== v);
    });
  });

  // AWS fold
  (function () {
    var tiers = AWS.tiers;
    var names = { PUB: "public tier", PRV: "private tier", INT: "internal tier", RGN: "peer VPC, other Region", ACC: "peer VPC, other account" };
    var tag = function (n) { var t = tiers[n]; return '<span class="node"><span class="tag' + (t === "RGN" || t === "ACC" ? " tag--dock" : "") + '" title="' + names[t] + '">' + t + '</span><span class="node__name">' + esc(n) + "</span></span>"; };
    var V = { allowed: "Allowed by config", blocked: "Blocked by config", unknown: "Unknown: incomplete or unsupported model" };
    var rows = AWS.paths.concat(AWS.variant.paths).map(function (p) {
      var expert = p.path_id === "A-04" || p.path_id === "A-05" || p.kind === "invalid_input_check";
      var pid = '<span class="id">' + p.path_id + "</span>" + (p.kind === "invalid_input_check" ? '<span class="kind">Invalid-input check</span>' : "");
      return '<tr' + (expert ? ' class="is-expert"' : "") + "><td>" + pid + "</td><td>" + tag(p.source) + "</td><td>" + tag(p.target) + '</td><td class="id">tcp/' + p.port + '</td><td><span class="v' + (p.verdict === "unknown" ? " v--unknown" : "") + '">' + V[p.verdict] +
        '</span><span class="why">' + esc(p.explanation) + '</span></td><td><details><summary>' + p.conditions.length + " condition" + (p.conditions.length > 1 ? "s" : "") + "</summary>" + conds(p.conditions) + '<div class="id">Batfish: ' + esc(p.batfish_forward) + (p.batfish_reverse ? ", reply " + esc(p.batfish_reverse) : "") + '</div></details><a class="raw" href="' + esc(p.evidence) + '" target="_blank" rel="noopener">Batfish answer</a></td><td class="obs">Not tested</td></tr>';
    }).join("");
    var a04 = AWS.paths.filter(function (p) { return p.path_id === "A-04"; })[0];
    var a04rule = a04.conditions.filter(function (x) { return x.indexOf("decided at the target") === 0; })[0] || "";
    var a08 = AWS.paths.filter(function (p) { return p.path_id === "A-08"; })[0];
    var img = AWS.engine.image ? esc(AWS.engine.image.replace(/@sha256:([0-9a-f]{12})[0-9a-f]+/, "@sha256:$1")) : "batfish/batfish";
    $("aws-body").innerHTML =
      "<p>Reachability on AWS is computed by Batfish (open source, Apache 2.0), run locally. This tool adds the matrix, the conditions behind each location, the checks that force a location to unknown, and an empty observed column for a live test to fill. The export is synthetic, generated with an AWS emulator (moto), not a live account. Nothing on this model was observed: it is kept apart from the lab register above.</p>" +
      '<div class="dockline"><span><span class="tag">PUB</span> <span class="tag">PRV</span> <span class="tag">INT</span> three tiers over three Availability Zones</span><span><span class="tag tag--dock">RGN</span> peer VPC in another Region</span><span><span class="tag tag--dock">ACC</span> peer VPC in another account</span></div>' +
      '<table class="aws"><thead><tr><th scope="col">Path</th><th scope="col">From</th><th scope="col">To</th><th scope="col">Port</th><th scope="col">Configuration analysis</th><th scope="col">Conditions and raw answer</th><th scope="col">Observed live</th></tr></thead><tbody>' + rows + "</tbody></table>" +
      '<p class="note">Across the inter-Region peering, a security group can only admit the peer by CIDR: AWS does not accept a reference to a security group of a peer VPC in a different Region (AWS documentation, <a href="https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html">Update your security groups to reference peer security groups</a>, read on 11 Dec 2026). Path A-04 is admitted that way (' + esc(a04rule.replace("decided at the target by ", "")) + "). Check A-09 runs on a copy of the export edited by hand so that one rule names the peer group instead, the form AWS refuses (the copy is in the repository, <code>aws_model/snapshot_variant</code>). Batfish alone answers " + esc(AWS.variant.paths[0].batfish_forward) + ", so the location is shown as unknown, never as blocked.</p>" +
      "<p>How a Batfish answer becomes a verdict: allowed only when the forward trace is ACCEPTED and every reply trace is ACCEPTED; blocked when it is denied or has no route; unknown for anything else, a missing reply trace included. Each row links the complete answer, with the query and the snapshot fingerprint.</p>" +
      "<p>" + esc(a08.path_id) + " has no route to its destination in this snapshot (Batfish: <code>" + esc(a08.batfish_forward) + "</code>). AWS VPC peering does not support transitive routing (<a href=\"https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html\">VPC peering basics</a>). Both peerings converted once the export carried <code>CidrBlockSet</code>, which the emulator leaves out.</p>" +
      "<p>What was done to the export, all recorded in <a href=\"data/aws_analysis.json\">aws_analysis.json</a>:</p><ul class=\"limits\">" + AWS.export_summary.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>" +
      '<p class="src">Engine: <span class="id">' + img + "</span>, pybatfish " + esc(AWS.engine.pybatfish) + '. Export fingerprint <span class="id">' + esc(AWS.snapshot_sha256.slice(0, 12)) + "</span>, run " + day(AWS.generated_utc) + ".</p>";
  })();

  // export commands
  var cmds = ["describe-vpcs", "describe-subnets", "describe-route-tables", "describe-security-groups", "describe-network-acls", "describe-network-interfaces", "describe-instances", "describe-vpc-peering-connections", "describe-internet-gateways", "describe-prefix-lists", "describe-vpc-endpoints"];
  $("cmds").textContent = "# once per account and per Region, read-only role\nmkdir -p aws_configs/$ACCOUNT/$REGION && cd aws_configs/$ACCOUNT/$REGION\n" +
    cmds.map(function (c) { return "aws ec2 " + c + " --region $REGION --output json > " + c + ".json"; }).join("\n");

  $("repro").innerHTML = "<p>Code, lab, Batfish runner and tests: <a href=\"" + window.SEG_REPO + "\">" + esc(window.SEG_REPO.replace("https://", "")) + "</a> (Apache 2.0). Docker and Python 3 are the only requirements; nothing reaches a cloud account.</p>" +
    '<pre class="cmds">make setup        # .venv with moto, boto3, pybatfish, jsonschema, pytest\nmake lab          # builds the three zones, runs the eight trials, writes evidence/ and results/trials.json\nmake matrix       # results/matrix.json from the stored outputs only\nmake batfish-up   # Batfish on 127.0.0.1:9996, image pinned by digest\nmake aws          # synthetic export, then results/aws_analysis.json and evidence/aws/\nmake batfish-down\nmake site         # this page\'s data, from the files above\nmake test</pre>' +
    '<p>Raw files behind this page: <a href="data/trials.json">trials.json</a>, <a href="data/matrix.json">matrix.json</a>, <a href="data/aws_analysis.json">aws_analysis.json</a>, <a href="data/policy.json">policy.json</a>, <a href="data/findings.json">findings.json</a>, <a href="data/fw_v1.rules.txt">fw_v1.rules</a>, <a href="data/fw_v2.rules.txt">fw_v2.rules</a>.</p>';

  // initial selection, from the address if present
  var h = decodeURIComponent(location.hash.slice(1));
  if (h) { var parts = h.split("/"); if (cellById(parts[0])) { sel.cell = parts[0]; sel.trial = parts[1] || null; } }
  select(sel.cell, sel.trial, false);
})();
