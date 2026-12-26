"use strict";

const $ = (id) => document.getElementById(id);
const node = (tag, text, className) => {
  const item = document.createElement(tag);
  if (text !== undefined && text !== null) item.textContent = String(text);
  if (className) item.className = className;
  return item;
};
const write = (id, value) => { $(id).textContent = value; };
const integerFormat = new Intl.NumberFormat("vi-VN", {maximumFractionDigits: 0, useGrouping: "always"});
const decimalFormats = [0, 1, 2, 3].map(
  (digits) => new Intl.NumberFormat("vi-VN", {minimumFractionDigits: digits, maximumFractionDigits: digits})
);
const integer = (value) => Number.isFinite(value) ? integerFormat.format(value) : "—";
const decimal = (value, digits = 3) => Number.isFinite(value) ? decimalFormats[digits].format(value) : "—";
const list = (value) => Array.isArray(value) ? value : [];
const maxBytes = 5 * 1024 * 1024;
const sampleIds = ["normal", "review", "duplicate"];
const state = {mode: "sample", samples: [], metric: "f1", results: [], active: null, lastHash: null};

const indicatorLabels = {
  claimed_spf_failure: "SPF khai báo lỗi",
  claimed_dkim_failure: "DKIM khai báo lỗi",
  authentication_claim_syntax_invalid: "Khai báo xác thực sai cú pháp",
  dkim_signature_syntax_invalid: "Chữ ký DKIM sai cú pháp",
  reply_to_domain_mismatch: "Miền Reply-To khác From",
  unusual_url_metadata: "URL có dấu hiệu cấu trúc bất thường",
  risky_attachment_extension: "Đuôi tệp đính kèm cần xem lại",
};

async function getJson(path, options = {}) {
  const response = await fetch(path, {...options, cache: "no-store"});
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    throw new Error(data?.error || "Không đọc được phản hồi từ DT124.");
  }
  return data;
}

function replaceRows(id, rows) {
  const elements = rows.map(([first, ...columns]) => {
    const row = node("tr");
    const heading = node("th", first);
    heading.scope = "row";
    row.append(heading, ...columns.map((value) => node("td", value)));
    return row;
  });
  $(id).replaceChildren(...elements);
}

function selectedSample() {
  const selection = document.querySelector("input[name=sample]:checked");
  return state.samples.find((sample) => sample.id === selection?.value);
}

function setError(message) {
  write("request-error", message);
  $("request-error").hidden = !message;
}

function updateRunButton() {
  const inputReady = state.mode === "file" ? $("eml-file").files.length > 0 : Boolean(selectedSample());
  $("analyze-run").disabled = Boolean(state.active) || !inputReady;
}

function setMode(mode) {
  state.mode = mode;
  $("sample-mode").setAttribute("aria-pressed", String(mode === "sample"));
  $("file-mode").setAttribute("aria-pressed", String(mode === "file"));
  $("sample-fields").hidden = mode !== "sample";
  $("file-fields").hidden = mode !== "file";
  setError("");
  updateRunButton();
}

function drawSampleInputs(samples) {
  state.samples = list(samples).filter((sample) => sampleIds.includes(sample.id));
  $("sample-load-error").hidden = state.samples.length > 0;
  const initial = state.samples.find((sample) => sample.id === "review") || state.samples[0];
  $("sample-options").replaceChildren(...state.samples.map((sample) => {
    const label = node("label", null, "sample-option");
    const radio = node("input");
    radio.type = "radio";
    radio.name = "sample";
    radio.value = sample.id;
    radio.checked = sample.id === initial?.id;
    radio.addEventListener("change", () => {
      setError("");
      updateRunButton();
    });
    const copy = node("span");
    copy.append(node("strong", sample.name), node("small", sample.description));
    label.append(radio, copy);
    return label;
  }));
  $("sample-downloads").replaceChildren(...state.samples.map((sample) => {
    const item = node("li");
    const link = node("a", sample.name);
    link.href = "/api/samples/" + sample.id + "/download";
    link.download = sample.id + ".eml";
    item.append(link);
    return item;
  }));
  updateRunButton();
}

function drawQualityChart() {
  const series = state.metric === "f1"
    ? [
      {key: "v1_f1", title: "V1", style: "marker-v1"},
      {key: "v2_f1", title: "V2 ngưỡng 0,50", style: "marker-v2"},
      {key: "v2_tuned_f1", title: "V2 chọn ngưỡng", style: "marker-tuned"},
    ]
    : [
      {key: "v1_ap", title: "V1", style: "marker-v1"},
      {key: "v2_ap", title: "V2", style: "marker-v2"},
    ];
  const metricName = state.metric.toUpperCase();
  if (!state.results.length) {
    $("quality-chart").replaceChildren(node("p", "Chưa có số liệu để vẽ.", "hint"));
    return;
  }

  const legend = node("div", null, "chart-legend");
  legend.append(...series.map((model) => node("span", model.title, model.style)));
  const chartRows = state.results.map((run) => {
    const seed = node("div", null, "chart-seed");
    const bars = node("div");
    bars.append(...series.map((model) => {
      const bar = node("div", null, "chart-bar " + model.style);
      const progress = node("progress");
      const value = run[model.key];
      progress.max = 1;
      progress.value = Number.isFinite(value) ? value : 0;
      progress.setAttribute("aria-label", model.title + ", " + metricName + ", seed " + run.seed);
      bar.append(progress, node("small", decimal(value)));
      return bar;
    }));
    seed.append(node("strong", "Seed " + run.seed), bars);
    return seed;
  });
  $("quality-chart").replaceChildren(legend, ...chartRows);

  if (state.metric === "f1") {
    const mean = (key) => state.results.reduce((sum, run) => sum + run[key], 0) / state.results.length;
    write("quality-summary", "F1 trung bình: " + decimal(mean("v1_f1")) + " ở v1, " +
      decimal(mean("v2_f1")) + " ở v2 dùng ngưỡng 0,50. V2 bỏ sót ít hơn, đồng thời có thêm cảnh báo nhầm.");
  } else {
    write("quality-summary", "AP đo chất lượng xếp hạng theo điểm. Hai cách chọn ngưỡng của v2 dùng cùng điểm xếp hạng nên cùng AP.");
  }
}

function selectMetric(metric) {
  state.metric = metric;
  $("chart-f1").setAttribute("aria-pressed", String(metric === "f1"));
  $("chart-ap").setAttribute("aria-pressed", String(metric === "ap"));
  drawQualityChart();
}

function drawOverview(data) {
  const dataset = data.dataset || {};
  const models = data.models || {};
  const optimizer = data.optimizer || {};
  state.results = list(data.results);
  write("model-v1-features", integer(models.v1_features));
  write("model-v2-features", integer(models.v2_features));
  write("model-training-count", integer(models.training_messages));
  write("fixture-messages", integer(models.training_messages));
  write("fixture-groups", integer(models.groups));
  write("fixture-classes", integer(models.positive) + " / " + integer(models.negative));
  write("dataset-parsed", integer(dataset.parsed) + " / " + integer(dataset.messages));
  write("dataset-urls", integer(dataset.url_messages));
  write("dataset-groups", integer(dataset.groups));
  write("dataset-auth-files", integer(dataset.auth_headers) + " / " + integer(dataset.attachments));
  write("speed-factor", decimal(optimizer.mean_speedup, 2));
  replaceRows("speed-rows", list(optimizer.pairs).map((pair) => [
    integer(pair.seed), decimal(pair.v1_seconds), decimal(pair.v2_seconds),
  ]));
  replaceRows("classification-rows", state.results.map((run) => [
    integer(run.seed), decimal(run.v1_f1), decimal(run.v2_f1), decimal(run.v2_tuned_f1),
    integer(run.v1_fp) + " / " + integer(run.v1_fn),
    integer(run.v2_fp) + " / " + integer(run.v2_fn),
  ]));
  const history = list(data.historical_optimizer?.pairs);
  if (history.length) {
    replaceRows("historical-rows", history.map((pair) => [
      integer(pair.run), decimal(pair.v1_seconds), decimal(pair.v2_seconds),
    ]));
    $("historical-panel").hidden = false;
  }

  const bootstrap = data.bootstrap;
  const fixed = list(bootstrap?.comparisons).find((comparison) => comparison.after === "variant_fixed_threshold");
  if (fixed && list(fixed.ci_95).length === 2) {
    const [low, high] = fixed.ci_95;
    write("bootstrap-note", "Seed " + integer(bootstrap.oof_seed) + ": v2 ngưỡng 0,50 tăng " +
      decimal(fixed.point_difference * 100, 2) + " điểm phần trăm F1 so với v1. Khoảng bootstrap ghép cặp 95%: " +
      decimal(low * 100, 2) + " đến " + decimal(high * 100, 2) + " điểm phần trăm trên bộ mô phỏng.");
    $("bootstrap-note").hidden = false;
  }
  drawSampleInputs(data.samples);
  drawQualityChart();
}

function joined(value) {
  return list(value).join(", ") || "Không có";
}

function metadataCard(title, content) {
  const card = node("article", null, "metadata-card");
  card.append(node("h4", title), content);
  return card;
}

function definitionList(fields) {
  const definitions = node("dl");
  for (const [label, value] of fields) {
    const item = node("div");
    item.append(node("dt", label), node("dd", value));
    definitions.append(item);
  }
  return definitions;
}

function metadataItems(values, empty, describe, count) {
  if (!values.length) return node("p", empty, "hint");
  const items = node("ul", null, "metadata-items");
  for (const value of values) {
    const [title, detail] = describe(value);
    const row = node("li");
    row.append(node("strong", title), node("small", detail));
    items.append(row);
  }
  if (Number.isFinite(count) && count > values.length) {
    items.append(node("li", "Hiển thị " + integer(values.length) + " trên " + integer(count) + " mục."));
  }
  return items;
}

function drawMetadata(metadata) {
  const header = metadata.headers || {};
  const authentication = metadata.authentication || {};
  const urls = list(metadata.urls);
  const attachments = list(metadata.attachments);
  const headings = definitionList([
    ["Miền From", joined(header.from_domains)],
    ["Miền Reply-To", joined(header.reply_to_domains)],
    ["Miền Return-Path", joined(header.return_path_domains)],
    ["Số dòng Received", integer(header.received_hop_count)],
  ]);
  const auth = definitionList([
    ["SPF khai báo", joined(authentication.spf_claims)],
    ["DKIM khai báo", joined(authentication.dkim_claims)],
    ["DMARC khai báo", joined(authentication.dmarc_claims)],
    ["Cú pháp khai báo", authentication.claim_syntax_valid == null
      ? "Không có" : authentication.claim_syntax_valid ? "Hợp lệ" : "Cần xem lại"],
  ]);
  const urlRows = metadataItems(urls, "Không trích được URL.", (url) => {
    const parts = [
      url.scheme ? String(url.scheme).toUpperCase() : null,
      url.host_is_ip ? "host là địa chỉ IP" : null,
      url.host_has_punycode ? "tên miền mã hóa IDNA" : null,
      url.nonstandard_port ? "cổng ngoài 80/443" : null,
    ].filter(Boolean);
    return [url.host || "Không rõ tên miền", parts.join(" · ")];
  }, metadata.url_count);
  const attachmentRows = metadataItems(attachments, "Không có metadata tệp.", (attachment) => [
    attachment.extension || "Không có đuôi tệp",
    [attachment.mime_type, attachment.double_extension ? "đuôi kép" : ""].filter(Boolean).join(" · "),
  ], metadata.attachment_count);
  $("metadata-cards").replaceChildren(
    metadataCard("Header", headings),
    metadataCard("Xác thực khai báo", auth),
    metadataCard("Tên miền trong URL", urlRows),
    metadataCard("Tệp đính kèm", attachmentRows),
  );
  $("metadata-section").hidden = false;
}

function showAnalysis(data, name, sampleId) {
  const threshold = data.threshold;
  const scores = data.scores;
  if (!data.metadata || !Number.isFinite(scores?.v1) || !Number.isFinite(scores?.v2) ||
      !Number.isFinite(threshold)) {
    throw new Error("Phản hồi phân tích thiếu dữ liệu.");
  }
  write("analyzed-name", name);
  const hash = data.content_sha256;
  write("analysis-hash", hash ? "SHA-256: " + hash : "");
  const normal = state.samples.find((sample) => sample.id === "normal");
  const duplicate = hash && sampleId === "duplicate" && hash === normal?.sha256;
  const matchesPrior = hash && state.lastHash?.hash === hash && state.lastHash?.name !== name;
  $("analysis-duplicate").hidden = !duplicate && !matchesPrior;
  if (duplicate) write("analysis-duplicate", "SHA-256 trùng với thư thông thường.");
  else if (matchesPrior) write("analysis-duplicate", "SHA-256 trùng với thư phân tích trước.");
  state.lastHash = {hash, name};

  write("score-threshold", decimal(threshold, 2));
  for (const model of ["v1", "v2"]) {
    write("score-" + model, decimal(scores[model]));
    $("bar-" + model).value = scores[model];
    write("flag-" + model, scores[model] >= threshold ? "Đạt ngưỡng xem lại" : "Dưới ngưỡng xem lại");
  }
  const indicators = list(data.indicators);
  write("indicator-heading", indicators.length ? "Dấu hiệu cần xem · " + integer(indicators.length) : "Không có cờ theo luật");
  $("indicators").replaceChildren(...indicators.map((indicator) =>
    node("li", Object.hasOwn(indicatorLabels, indicator) ? indicatorLabels[indicator] : indicator)
  ));
  write("baseline-summary", data.baseline ? "Luật cơ sở đề nghị xem lại thư." : "Luật cơ sở chưa đánh dấu thư.");
  $("output-empty").hidden = true;
  $("output-result").hidden = false;
  drawMetadata(data.metadata);
  write("result-state", "Đã phân tích");
  $("result-state").dataset.state = "done";
  write("request-status", "Đã phân tích " + name + ". Có " + integer(indicators.length) + " dấu hiệu theo luật.");
}

async function analyze() {
  if (state.active) return;
  setError("");
  let path = "/api/analyze";
  let options = {};
  let inputName;
  let sampleId;
  if (state.mode === "sample") {
    const sample = selectedSample();
    if (!sample) return setError("Hãy chọn một thư mẫu.");
    path = "/api/samples/" + sample.id;
    sampleId = sample.id;
    inputName = sample.name;
  } else {
    const file = $("eml-file").files[0];
    if (!file || !file.name.toLowerCase().endsWith(".eml")) return setError("Hãy chọn một tệp có đuôi .eml.");
    if (!file.size || file.size > maxBytes) return setError("Tệp phải có dữ liệu và không quá 5 MiB.");
    inputName = file.name;
    options = {method: "POST", headers: {"Content-Type": "application/octet-stream"}, body: file};
  }
  const request = new AbortController();
  state.active = request;
  updateRunButton();
  $("output-panel").setAttribute("aria-busy", "true");
  $("result-state").dataset.state = "busy";
  write("result-state", "Đang phân tích");
  write("request-status", "Đang phân tích " + inputName);
  const timeout = setTimeout(() => request.abort(), 15000);
  try {
    const data = await getJson(path, {...options, signal: request.signal});
    showAnalysis(data, inputName, sampleId);
    $("output-title").focus({preventScroll: window.innerWidth > 645});
  } catch (error) {
    const message = error.name === "AbortError" ? "Phân tích quá thời gian. Hãy thử lại với tệp nhỏ hơn." : error.message;
    setError(message);
    write("result-state", $("output-result").hidden ? "Chưa có kết quả" : "Kết quả lần trước");
    $("result-state").dataset.state = "error";
    write("request-status", "");
  } finally {
    clearTimeout(timeout);
    state.active = null;
    $("output-panel").removeAttribute("aria-busy");
    updateRunButton();
  }
}

$("analyze-form").addEventListener("submit", (event) => {
  event.preventDefault();
  analyze();
});
$("sample-mode").addEventListener("click", () => setMode("sample"));
$("file-mode").addEventListener("click", () => setMode("file"));
$("eml-file").addEventListener("change", () => {
  setError("");
  updateRunButton();
});
$("chart-f1").addEventListener("click", () => selectMetric("f1"));
$("chart-ap").addEventListener("click", () => selectMetric("ap"));

updateRunButton();
getJson("/api/overview").then(drawOverview).catch(() => {
  $("overview-error").hidden = false;
  $("sample-load-error").hidden = false;
  $("quality-chart").replaceChildren(node("p", "Chưa có số liệu để vẽ.", "hint"));
});
