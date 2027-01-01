/* 자산관리 PWA
 * 데이터는 AES-256-GCM(PBKDF2-HMAC-SHA256, 200k)으로 암호화된 data.enc.json 하나뿐이고,
 * 비밀번호는 Web Crypto로만 이 기기 안에서 처리된다.
 */
(function () {
  'use strict';

  /* ───────────── 유틸 ───────────── */
  var $ = function (id) { return document.getElementById(id); };
  var comma = function (n) { return String(Math.abs(Math.round(n))).replace(/\B(?=(\d{3})+(?!\d))/g, ','); };

  function won(n) {
    var s = n < 0 ? '-' : '';
    n = Math.abs(Math.round(n));
    var eok = Math.floor(n / 1e8), man = Math.floor((n % 1e8) / 1e4);
    if (eok > 0) return (s + eok + '억 ' + (man ? comma(man) + '만' : '')).trim();
    if (man > 0) return s + comma(man) + '만';
    return s + comma(n);
  }
  function wonW(n) { return won(n) + '원'; }
  function num(n) { return (n < 0 ? '-' : '') + comma(n); }
  function wonShort(v) {
    if (Math.abs(v) >= 1e8) return (v / 1e8).toFixed(1) + '억';
    if (Math.abs(v) >= 1e4) return Math.round(v / 1e4) + '만';
    return String(Math.round(v));
  }
  function pct(a, d) { d = (d == null ? 1 : d); return (a > 0 ? '+' : '') + (a * 100).toFixed(d) + '%'; }
  function dateShort(d) { return d.slice(2).replace(/-/g, '.'); }
  function wonCell(v) { return Math.abs(v) < 50000 ? '–' : won(v); }

  var C = { cash: '#4E7CFF', saving: '#2AC769', invest: '#FFB020', our: '#7C5CFF', real: '#94A3B8' };
  var KEYS = ['cash', 'saving', 'invest', 'our', 'real'];
  var LABEL = { cash: '현금·입출금', saving: '저축', invest: '투자', our: '우리사주', real: '부동산·기타' };
  var CATNAME = { cash: '현금·입출금', saving: '저축(청약·적금·연금)', invest: '투자(주식·ISA)', our: '우리사주(하이브)', real: '부동산·기타' };

  /* ───────────── 상태 ───────────── */
  var DATA = null, S = [];
  var curYear = 'all', selected = 0, catSel = 'cash';
  var shown = { cash: true, saving: true, invest: true, our: true, real: true };
  var mainGeom = null, tipTimer = 0;

  /* ───────────── 암호 ───────────── */
  var ENC_URL = 'data.enc.json';
  var envPromise = null;

  function b64ToBytes(b64) {
    var s = atob(b64), u = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
    return u;
  }

  function getEnvelope() {
    if (!envPromise) {
      envPromise = fetch(ENC_URL, { cache: 'no-store' })
        .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .catch(function (e) { envPromise = null; throw e; });
    }
    return envPromise;
  }

  async function deriveKey(pin, salt, iter) {
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin),
      { name: 'PBKDF2' }, false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }

  async function decryptWith(pin) {
    if (!(window.crypto && crypto.subtle)) { var e = new Error('no-crypto'); throw e; }
    var env = await getEnvelope();
    var key = await deriveKey(pin, b64ToBytes(env.kdf.salt), env.kdf.iterations || 200000);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(env.iv), tagLength: 128,
        additionalData: new TextEncoder().encode(env.aad || '') },
      key, b64ToBytes(env.ct));
    return JSON.parse(new TextDecoder('utf-8').decode(plain));
  }

  /* ───────────── 잠금 화면 ───────────── */
  var buf = '', PIN_LEN = 6, busy = false;

  function paintDots() {
    var kids = $('dots').children;
    for (var i = 0; i < kids.length; i++) kids[i].classList.toggle('on', i < buf.length);
  }
  function msg(text, isErr) {
    var m = $('lockMsg');
    m.textContent = text || '';
    m.classList.toggle('err', !!isErr);
  }
  function shake() {
    var d = $('dots');
    d.classList.remove('shake');
    void d.offsetWidth;
    d.classList.add('shake');
  }
  function push(d) {
    if (busy) return;
    if (buf.length >= PIN_LEN) return;
    buf += d;
    paintDots();
    if ($('lockMsg').classList.contains('err')) msg('');
    if (buf.length === PIN_LEN) setTimeout(tryUnlock, 80);
  }
  function backspace() {
    if (busy) return;
    buf = buf.slice(0, -1);
    paintDots();
  }

  async function tryUnlock() {
    if (busy) return;
    busy = true;
    var dots = $('dots');
    dots.classList.add('busy');
    msg('확인 중…');
    try {
      var data = await decryptWith(buf);
      dots.classList.remove('busy');
      busy = false;
      openApp(data);
    } catch (err) {
      dots.classList.remove('busy');
      busy = false;
      buf = '';
      paintDots();
      shake();
      if (err && err.name === 'OperationError') msg('비밀번호가 맞지 않아요', true);
      else if (err && err.message === 'no-crypto') msg('보안 연결(HTTPS)에서만 열 수 있어요', true);
      else msg('데이터를 불러오지 못했어요. 다시 시도해 주세요', true);
    }
  }

  function openApp(data) {
    DATA = data;
    S = data.snaps || [];
    selected = S.length - 1;
    curYear = 'all';
    buf = ''; paintDots(); msg('');
    $('lockScreen').hidden = true;
    $('app').hidden = false;
    document.body.classList.remove('locked');
    window.scrollTo(0, 0);
    renderAll();
  }

  function lockApp() {
    if (!DATA) return;
    DATA = null; S = []; selected = 0;
    curYear = 'all'; catSel = 'cash';
    shown = { cash: true, saving: true, invest: true, our: true, real: true };
    mainGeom = null;
    $('app').hidden = true;
    ['tabs', 'metaLine', 'kpis', 'mainChart', 'catChart', 'catLegend', 'donut',
      'compList', 'snapList', 'catTabs', 'catView', 'salaryChart', 'salaryList', 'notes']
      .forEach(function (id) { var n = $(id); if (n) n.innerHTML = ''; });
    $('lockScreen').hidden = false;
    $('lockScreen').scrollTop = 0;
    document.body.classList.add('locked');
    window.scrollTo(0, 0);
    buf = ''; paintDots(); msg('');
  }

  /* ───────────── 필터 ───────────── */
  function filtered() {
    return curYear === 'all' ? S : S.filter(function (s) { return s.year === Number(curYear); });
  }
  function view() { var f = filtered(); return f.length ? f : S; }

  /* ───────────── 상단 탭 ───────────── */
  function renderTabs() {
    var years = [];
    S.forEach(function (s) { if (years.indexOf(s.year) < 0) years.push(s.year); });
    var items = [['all', '전체']].concat(years.map(function (y) { return [String(y), y + '년']; }));
    var el = $('tabs');
    el.innerHTML = items.map(function (it) {
      return '<button type="button" class="chip ' + (curYear === it[0] ? 'on' : '') + '" data-k="' + it[0] + '">' + it[1] + '</button>';
    }).join('');
    el.querySelectorAll('.chip').forEach(function (b) {
      b.onclick = function () {
        curYear = b.dataset.k;
        var f = filtered();
        selected = S.findIndex(function (s) { return s.date === f[f.length - 1].date; });
        renderAll();
        el.scrollLeft = 0;
      };
    });
    var on = el.querySelector('.chip.on');
    if (on && el.scrollWidth > el.clientWidth) el.scrollLeft = Math.max(0, on.offsetLeft - 40);
  }

  /* ───────────── KPI ───────────── */
  function renderKpis() {
    var f = view();
    var last = f[f.length - 1], first = f[0];
    var idxAll = S.findIndex(function (s) { return s.date === last.date; });
    var prevAll = idxAll > 0 ? S[idxAll - 1] : null;
    var peak = S.reduce(function (a, b) { return b.total > a.total ? b : a; }, S[0]);
    var maxIn = f.reduce(function (a, b) { return b.total > a.total ? b : a; }, f[0]);
    var isAll = curYear === 'all';
    var base = isAll ? S[0] : first;
    var growth = (last.total - base.total) / base.total;
    var dlt = prevAll ? last.total - prevAll.total : 0;
    var dRate = prevAll ? dlt / prevAll.total : 0;
    var top = isAll ? peak : maxIn;

    var cards = [
      { lab: isAll ? '최신 총자산' : '기간 말 총자산', val: won(last.total), unit: '원',
        hint: dateShort(last.date) + (last.loan ? ' · 대출 차감 후' : ' · 노트 ' + last.page + 'p'), cls: '' },
      { lab: '직전 기록 대비', val: (dlt >= 0 ? '+' : '−') + won(Math.abs(dlt)), unit: '원',
        hint: prevAll ? dateShort(prevAll.date) + ' → ' + dateShort(last.date) + ' · ' + pct(dRate) : '-',
        cls: dlt >= 0 ? 'up' : 'down' },
      { lab: isAll ? '최초 기록 대비' : '연초 대비 성장률', val: pct(growth), unit: '',
        hint: isAll ? '21.05.05 ' + won(S[0].total) + '원' : dateShort(first.date) + ' 기준',
        cls: growth >= 0 ? 'up' : 'down' },
      { lab: isAll ? '역대 최고' : '연중 최고', val: won(top.total), unit: '원',
        hint: dateShort(top.date) + ' · 현재 ' + pct((last.total - top.total) / top.total), cls: '' }
    ];

    $('kpis').innerHTML = cards.map(function (c) {
      return '<div class="kpi"><div class="lab">' + c.lab + '</div>' +
        '<div class="val ' + c.cls + '">' + c.val + (c.unit ? '<small>' + c.unit + '</small>' : '') + '</div>' +
        '<div class="hint">' + c.hint + '</div></div>';
    }).join('');

    var days = (new Date(S[S.length - 1].date) - new Date(S[0].date)) / 86400000;
    $('metaLine').innerHTML =
      '스냅샷 <b>' + S.length + '개</b> · 기간 <b>' + (Math.round(days / 365 * 10) / 10) + '년</b> · ' +
      '최고 <b>' + wonW(peak.total) + '</b> (' + dateShort(peak.date) + ')<br>' +
      '<span class="warn">2026.11.01 퇴직금 반영 시 약 1억 6,584만원</span>';
    $('barDate').textContent = dateShort(S[S.length - 1].date);
  }

  /* ───────────── 툴팁 ───────────── */
  function tip(px, py, html) {
    var t = $('tt');
    var w = window.innerWidth;
    t.innerHTML = html;
    t.style.left = Math.min(Math.max(px, 78), w - 78) + 'px';
    t.style.top = Math.max(py, 74) + 'px';
    t.style.opacity = '1';
    clearTimeout(tipTimer);
  }
  function hideTip(delay) {
    clearTimeout(tipTimer);
    tipTimer = setTimeout(function () { $('tt').style.opacity = '0'; }, delay || 0);
  }

  /* ───────────── 총자산 추이 ───────────── */
  function renderMain() {
    var host = $('mainChart');
    if (!S.length) return;
    var f = view();
    var W = Math.max(host.clientWidth || 320, 280), H = 250;
    var pad = { l: 44, r: 12, t: 16, b: 28 };
    var max = 0;
    f.forEach(function (s) { if (s.total > max) max = s.total; });
    var yMax = max * 1.13 || 1;
    var t0 = new Date(f[0].date).getTime();
    var t1 = new Date(f[f.length - 1].date).getTime();
    var span = Math.max(t1 - t0, 1);
    var xs = f.map(function (s) { return pad.l + (new Date(s.date).getTime() - t0) / span * (W - pad.l - pad.r); });
    var ys = f.map(function (s) { return pad.t + (1 - s.total / yMax) * (H - pad.t - pad.b); });

    var g = '';
    for (var i = 0; i <= 4; i++) {
      var v = yMax / 4 * i, yy = pad.t + (1 - v / yMax) * (H - pad.t - pad.b);
      g += '<line x1="' + pad.l + '" x2="' + (W - pad.r) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '" stroke="#F2F4F7"/>';
      g += '<text x="' + (pad.l - 7) + '" y="' + (yy + 3.4).toFixed(1) + '" text-anchor="end" font-size="9.5" fill="#A3ACB9">' + wonShort(v) + '</text>';
    }

    var yearSeen = [];
    f.forEach(function (s) {
      if (yearSeen.indexOf(s.year) >= 0) return;
      yearSeen.push(s.year);
      var xx = xs[f.indexOf(s)];
      if (xx > pad.l + 8) {
        g += '<line x1="' + xx.toFixed(1) + '" x2="' + xx.toFixed(1) + '" y1="' + pad.t + '" y2="' + (H - pad.b) + '" stroke="#E7ECF3" stroke-dasharray="3 4"/>';
      }
      if (xx < W - pad.r - 16) {
        g += '<text x="' + (xx + 5).toFixed(1) + '" y="' + (H - pad.b + 17) + '" font-size="9.5" fill="#A3ACB9">' + s.year + '</text>';
      }
    });

    var line = '', pts = [];
    f.forEach(function (s, k) {
      line += (k ? 'L' : 'M') + xs[k].toFixed(1) + ',' + ys[k].toFixed(1) + ' ';
      pts.push(xs[k].toFixed(1) + ',' + ys[k].toFixed(1));
    });
    var area = line + 'L' + xs[xs.length - 1].toFixed(1) + ',' + (H - pad.b) + ' L' + xs[0].toFixed(1) + ',' + (H - pad.b) + ' Z';

    var dots = '';
    if (f.length <= 30) {
      f.forEach(function (s, k) {
        dots += '<circle class="pt" data-i="' + k + '" cx="' + xs[k].toFixed(1) + '" cy="' + ys[k].toFixed(1) +
          '" r="2.1" fill="#fff" stroke="#3182F6" stroke-width="1.8"/>';
      });
    }

    host.innerHTML =
      '<svg width="100%" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' +
        '<defs><linearGradient id="mainGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#3182F6" stop-opacity=".20"/>' +
          '<stop offset="100%" stop-color="#3182F6" stop-opacity="0"/>' +
        '</linearGradient></defs>' +
        g +
        '<path d="' + area + '" fill="url(#mainGrad)"/>' +
        '<path d="' + line + '" fill="none" stroke="#3182F6" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>' +
        dots +
        '<line id="guide" x1="0" x2="0" y1="' + pad.t + '" y2="' + (H - pad.b) + '" stroke="#B9C4D2" stroke-width="1" stroke-dasharray="3 3" opacity="0"/>' +
        '<circle id="selDot" r="5" cx="' + xs[xs.length - 1] + '" cy="' + ys[ys.length - 1] + '" fill="#fff" stroke="#111827" stroke-width="2.4"/>' +
      '</svg>';

    mainGeom = { f: f, xs: xs, ys: ys, W: W, H: H };
    syncMain();

    var svg = host.querySelector('svg');
    var guide = host.querySelector('#guide');

    function nearest(clientX) {
      var r = svg.getBoundingClientRect();
      var px = (clientX - r.left) / Math.max(r.width, 1) * W;
      var best = 0, bd = 1e9;
      for (var k = 0; k < xs.length; k++) {
        var d = Math.abs(xs[k] - px);
        if (d < bd) { bd = d; best = k; }
      }
      return best;
    }
    function showAt(k) {
      var s = f[k], r = svg.getBoundingClientRect();
      var px = r.left + xs[k] / W * r.width;
      var py = r.top + ys[k] / H * r.height - 10;
      tip(px, py,
        '<b>' + dateShort(s.date) + '</b> · ' + s.page + 'p<br>총자산 <b>' + wonW(s.total) + '</b>' +
        (s.delta != null
          ? '<br><span class="' + (s.delta >= 0 ? 'up' : 'down') + '">' + (s.delta >= 0 ? '▲ ' : '▼ ') + wonW(Math.abs(s.delta)) + '</span>'
          : ''));
      guide.setAttribute('x1', xs[k].toFixed(1));
      guide.setAttribute('x2', xs[k].toFixed(1));
      guide.setAttribute('opacity', '.9');
      var idx = S.findIndex(function (z) { return z.date === s.date; });
      if (idx >= 0 && idx !== selected) applySelection(idx);
    }

    var pressed = false;
    svg.addEventListener('pointerdown', function (e) {
      pressed = true;
      showAt(nearest(e.clientX));
    });
    svg.addEventListener('pointerup', function () { if (pressed) { pressed = false; hideTip(1800); } });
    svg.addEventListener('pointercancel', function () { pressed = false; hideTip(600); guide.setAttribute('opacity', '0'); });
    svg.addEventListener('pointermove', function (e) {
      if (e.pointerType === 'mouse' && !pressed) showAt(nearest(e.clientX));
    });
    svg.addEventListener('pointerleave', function () { if (!pressed) { hideTip(120); guide.setAttribute('opacity', '0'); } });

    $('trendDesc').textContent = (curYear === 'all' ? '2021.05 – 2026.11 전체' : curYear + '년') + ' · ' + f.length + '개 스냅샷';
  }

  function syncMain() {
    if (!mainGeom) return;
    var i = mainGeom.f.findIndex(function (s) { return s.date === S[selected].date; });
    var dot = $('selDot');
    if (!dot) return;
    if (i < 0) { dot.setAttribute('r', '0'); }
    else {
      dot.setAttribute('r', '5');
      dot.setAttribute('cx', mainGeom.xs[i].toFixed(1));
      dot.setAttribute('cy', mainGeom.ys[i].toFixed(1));
    }
    var host = $('mainChart');
    if (host) {
      host.querySelectorAll('.pt').forEach(function (c) {
        c.setAttribute('r', (+c.dataset.i === i) ? '0' : '2.1');
      });
    }
    $('selPill').textContent = dateShort(S[selected].date);
  }

  /* ───────────── 카테고리별 추이 ───────────── */
  function renderCatChart() {
    var host = $('catChart');
    var f = view();
    var W = Math.max(host.clientWidth || 300, 260), H = 206;
    var pad = { l: 40, r: 10, t: 12, b: 20 };
    var vals = [];
    KEYS.forEach(function (k) { if (shown[k]) f.forEach(function (s) { vals.push(s[k]); }); });
    var hi = Math.max(1, Math.max.apply(null, vals));
    var lo = Math.min(0, Math.min.apply(null, vals));
    var yMax = hi * 1.08, yMin = lo * 1.12;
    if (yMax === yMin) yMax = yMin + 1;
    var t0 = new Date(f[0].date).getTime(), t1 = new Date(f[f.length - 1].date).getTime();
    var span = Math.max(t1 - t0, 1);
    var xf = function (d) { return pad.l + (new Date(d).getTime() - t0) / span * (W - pad.l - pad.r); };
    var yf = function (v) { return pad.t + (1 - (v - yMin) / (yMax - yMin)) * (H - pad.t - pad.b); };

    var g = '';
    for (var i = 0; i <= 3; i++) {
      var v = yMin + (yMax - yMin) / 3 * i, yy = yf(v);
      g += '<line x1="' + pad.l + '" x2="' + (W - pad.r) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '" stroke="#F4F6F9"/>';
      g += '<text x="' + (pad.l - 6) + '" y="' + (yy + 3.2).toFixed(1) + '" text-anchor="end" font-size="9" fill="#B0B8C1">' + wonShort(v) + '</text>';
    }
    if (yMin < 0) {
      var zy = yf(0);
      g += '<line x1="' + pad.l + '" x2="' + (W - pad.r) + '" y1="' + zy.toFixed(1) + '" y2="' + zy.toFixed(1) + '" stroke="#DDE3EA" stroke-dasharray="3 3"/>';
    }
    KEYS.forEach(function (k) {
      if (!shown[k]) return;
      var d = '';
      f.forEach(function (s, n) { d += (n ? 'L' : 'M') + xf(s.date).toFixed(1) + ',' + yf(s[k]).toFixed(1) + ' '; });
      g += '<path d="' + d + '" fill="none" stroke="' + C[k] + '" stroke-width="1.9" stroke-linejoin="round" stroke-linecap="round"/>';
    });

    host.innerHTML = '<svg width="100%" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '">' + g + '</svg>';

    $('catLegend').innerHTML = KEYS.map(function (k) {
      return '<div class="lg ' + (shown[k] ? '' : 'off') + '" data-k="' + k + '"><span class="dot" style="background:' + C[k] + '"></span>' + LABEL[k] + '</div>';
    }).join('');
    $('catLegend').querySelectorAll('.lg').forEach(function (el) {
      el.onclick = function () { shown[el.dataset.k] = !shown[el.dataset.k]; renderCatChart(); };
    });
  }

  /* ───────────── 도넛 ───────────── */
  function renderDonut() {
    var s = S[selected];
    var vals = KEYS.map(function (k) { return { k: k, v: s[k] }; }).filter(function (o) { return o.v > 0; });
    var sum = vals.reduce(function (a, b) { return a + b.v; }, 0) || 1;
    var R = 61, r = 42, cx = 76, cy = 76, out = '', a0 = -Math.PI / 2;
    vals.forEach(function (o) {
      var a1 = a0 + o.v / sum * Math.PI * 2;
      var large = (a1 - a0) > Math.PI ? 1 : 0;
      var P = function (ang, rad) { return [(cx + Math.cos(ang) * rad).toFixed(2), (cy + Math.sin(ang) * rad).toFixed(2)]; };
      var p0 = P(a0, R), p1 = P(a1, R), p2 = P(a1, r), p3 = P(a0, r);
      out += '<path d="M' + p0[0] + ',' + p0[1] + ' A' + R + ',' + R + ' 0 ' + large + ' 1 ' + p1[0] + ',' + p1[1] +
        ' L' + p2[0] + ',' + p2[1] + ' A' + r + ',' + r + ' 0 ' + large + ' 0 ' + p3[0] + ',' + p3[1] + ' Z" fill="' + C[o.k] + '" opacity=".93"/>';
      a0 = a1;
    });
    if (!out) out = '<circle cx="' + cx + '" cy="' + cy + '" r="' + ((R + r) / 2) + '" fill="none" stroke="#EDF0F4" stroke-width="' + (R - r) + '"/>';
    $('donut').innerHTML = '<svg width="152" height="152" viewBox="0 0 152 152">' + out +
      '<text x="' + cx + '" y="' + (cy - 5) + '" text-anchor="middle" font-size="9.5" fill="#8B95A1">총자산</text>' +
      '<text x="' + cx + '" y="' + (cy + 12) + '" text-anchor="middle" font-size="12.5" font-weight="700" fill="#111827">' + won(s.total) + '</text>' +
      '</svg>';
    $('donutDesc').textContent = dateShort(s.date) + ' 기준 · 노트 ' + s.page + 'p';
  }

  function renderComp() {
    var s = S[selected];
    var sum = KEYS.reduce(function (a, k) { return a + Math.max(0, s[k]); }, 0) || 1;
    var html = KEYS.map(function (k) {
      var v = s[k], rt = v / sum * 100;
      return '<div class="comp"><div class="nm"><span class="dot" style="background:' + C[k] + '"></span>' + LABEL[k] +
        '<span class="rt">' + rt.toFixed(1) + '%</span></div>' +
        '<div class="am" style="color:' + (v < 0 ? '#3182F6' : 'inherit') + '">' + wonW(v) + '</div></div>';
    }).join('');
    if (Math.abs(s.adjust) > 50000) {
      html += '<div class="comp"><div class="nm"><span class="dot" style="background:#CBD5E1"></span>기타·조정' +
        '<span class="rt">–</span></div><div class="am" style="color:' + (s.adjust < 0 ? '#3182F6' : 'inherit') + '">' + wonW(s.adjust) + '</div></div>';
    }
    $('compList').innerHTML = html;
  }

  /* ───────────── 스냅샷 목록 ───────────── */
  function rowsHtml(list, total) {
    if (!list || !list.length) {
      return '<div class="drow" style="color:#B0B8C1"><span>기록 없음</span><b>–</b></div>';
    }
    return list.map(function (it) {
      return '<div class="drow ' + (it[1] < 0 ? 'minus' : '') + '"><span>' + it[0] + '</span><b>' + num(it[1]) + '</b></div>';
    }).join('') + '<div class="drow sum"><span>합계</span><b>' + num(total) + '</b></div>';
  }

  function detailHtml(s) {
    var boxes = [];
    boxes.push('<div class="dbox"><div class="t"><span>현금·입출금</span><span>' + won(s.cash) + '원</span></div>' + rowsHtml(s.items.cash, s.cash) + '</div>');
    boxes.push('<div class="dbox"><div class="t"><span>저축</span><span>' + won(s.saving) + '원</span></div>' + rowsHtml(s.items.saving, s.saving) + '</div>');
    boxes.push('<div class="dbox"><div class="t"><span>투자</span><span>' + won(s.invest) + '원</span></div>' + rowsHtml(s.items.invest, s.invest) + '</div>');

    var our;
    if (s.shares) {
      our = '<div class="drow"><span>보유 주수</span><b>' + num(s.shares) + '주</b></div>' +
        '<div class="drow"><span>주당 단가</span><b>' + num(s.price) + '</b></div>' +
        '<div class="drow"><span>평가액</span><b>' + num(s.gross) + '</b></div>' +
        (s.loan ? '<div class="drow minus"><span>우리사주 대출</span><b>-' + num(s.loan) + '</b></div>' : '') +
        '<div class="drow sum"><span>순액</span><b>' + num(s.our) + '</b></div>';
    } else {
      our = '<div class="drow" style="color:#B0B8C1"><span>기록 없음</span><b>–</b></div>';
    }
    boxes.push('<div class="dbox"><div class="t"><span>우리사주(하이브)</span><span>' + won(s.our) + '원</span></div>' + our + '</div>');

    if (s.items.realestate.length || Math.abs(s.adjust) > 50000) {
      var inner = s.items.realestate.map(function (it) {
        return '<div class="drow"><span>' + it[0] + '</span><b>' + num(it[1]) + '</b></div>';
      }).join('');
      if (Math.abs(s.adjust) > 50000) {
        inner += '<div class="drow ' + (s.adjust < 0 ? 'minus' : '') + '"><span>기타·조정</span><b>' + num(s.adjust) + '</b></div>';
      }
      boxes.push('<div class="dbox"><div class="t"><span>부동산·기타</span><span>' + won(s.real) + '원</span></div>' + inner + '</div>');
    }
    return '<div class="dgrid">' + boxes.join('') + '</div><div class="sd-note">' + s.note + '</div>';
  }

  function renderSnapList() {
    var f = view().slice().reverse();
    var selDate = S[selected].date;
    $('cntPill').textContent = view().length + '개';
    $('snapList').innerHTML = f.map(function (s) {
      var i = S.findIndex(function (z) { return z.date === s.date; });
      var open = (s.date === selDate);
      var d = s.delta;
      var dcls = d == null ? '' : (d >= 0 ? 'up' : 'down');
      var dtxt = d == null ? '—' : ((d >= 0 ? '▲ ' : '▼ ') + won(Math.abs(d)));
      return '<div class="snap' + (open ? ' open' : '') + '">' +
        '<div class="srow" data-i="' + i + '" role="button" tabindex="0">' +
          '<div><div class="s-date">' + dateShort(s.date) + '<span class="s-pg">' + s.page + 'p</span></div>' +
          '<div class="s-total">' + won(s.total) + '<small>원</small></div></div>' +
          '<div class="s-side"><div class="s-delta ' + dcls + '">' + dtxt + '</div><div class="s-caret">▼</div></div>' +
        '</div>' + (open ? '<div class="sdetail">' + detailHtml(s) + '</div>' : '') +
      '</div>';
    }).join('');
  }

  /* ───────────── 항목별 보기 ───────────── */
  function renderCatTabs() {
    var el = $('catTabs');
    el.innerHTML = KEYS.map(function (k) {
      return '<button type="button" class="chip ' + (catSel === k ? 'on' : '') + '" data-k="' + k + '">' + LABEL[k] + '</button>';
    }).join('');
    el.querySelectorAll('.chip').forEach(function (b) {
      b.onclick = function () { catSel = b.dataset.k; renderCatTabs(); renderCatView(); };
    });
  }

  function spark(f, key, W, H) {
    var vals = f.map(function (s) { return s[key]; });
    var hi = Math.max(1, Math.max.apply(null, vals)), lo = Math.min(0, Math.min.apply(null, vals));
    var pad = { l: 2, r: 2, t: 8, b: 8 };
    var n = f.length;
    var px = function (i) { return pad.l + (n === 1 ? 0 : i / (n - 1)) * (W - pad.l - pad.r); };
    var py = function (v) { return pad.t + (1 - (v - lo) / ((hi - lo) || 1)) * (H - pad.t - pad.b); };
    var d = '';
    f.forEach(function (s, i) { d += (i ? 'L' : 'M') + px(i).toFixed(1) + ',' + py(s[key]).toFixed(1) + ' '; });
    var area = d + 'L' + px(n - 1).toFixed(1) + ',' + (H - pad.b) + ' L' + px(0).toFixed(1) + ',' + (H - pad.b) + ' Z';
    var zero = lo < 0 ? '<line x1="' + pad.l + '" x2="' + (W - pad.r) + '" y1="' + py(0).toFixed(1) + '" y2="' + py(0).toFixed(1) + '" stroke="#DDE3EA" stroke-dasharray="3 3"/>' : '';
    return '<svg width="100%" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '">' +
      '<defs><linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0%" stop-color="' + C[key] + '" stop-opacity=".24"/><stop offset="100%" stop-color="' + C[key] + '" stop-opacity="0"/>' +
      '</linearGradient></defs>' + zero +
      '<path d="' + area + '" fill="url(#sparkGrad)"/>' +
      '<path d="' + d + '" fill="none" stroke="' + C[key] + '" stroke-width="2.1" stroke-linejoin="round" stroke-linecap="round"/>' +
      '<circle cx="' + px(n - 1).toFixed(1) + '" cy="' + py(vals[n - 1]).toFixed(1) + '" r="3.6" fill="#fff" stroke="' + C[key] + '" stroke-width="2.2"/>' +
      '</svg>';
  }

  function renderCatView() {
    var s = S[selected], f = view(), k = catSel;
    var idx = S.findIndex(function (z) { return z.date === s.date; });
    var prev = idx > 0 ? S[idx - 1] : null;
    var d = prev ? s[k] - prev[k] : null;
    var peak = f.reduce(function (a, b) { return b[k] > a[k] ? b : a; }, f[0]);
    var low = f.reduce(function (a, b) { return b[k] < a[k] ? b : a; }, f[0]);
    var share = KEYS.reduce(function (a, kk) { return a + Math.max(0, s[kk]); }, 0) || 1;
    var host = $('catView');
    var listRows = f.slice().reverse().map(function (x) {
      var i2 = S.findIndex(function (z) { return z.date === x.date; });
      var p2 = i2 > 0 ? S[i2 - 1] : null;
      var dd = p2 ? x[k] - p2[k] : null;
      var extra = (k === 'our')
        ? '<span class="td-sub">' + (x.shares ? num(x.shares) + '주 · ' + num(x.price) : '기록 없음') + '</span>'
        : '';
      return '<tr data-date="' + x.date + '" class="' + (x.date === s.date ? 'sel' : '') + '">' +
        '<td>' + dateShort(x.date) + extra + '</td><td>' + num(x[k]) + '</td>' +
        '<td class="' + (dd == null ? '' : (dd >= 0 ? 'up' : 'down')) + '">' +
        (dd == null ? '–' : (dd >= 0 ? '+' : '−') + num(Math.abs(dd))) + '</td></tr>';
    }).join('');

    host.innerHTML =
      '<div class="cv-lab"><span class="dot" style="background:' + C[k] + '"></span>' + CATNAME[k] + ' · ' + dateShort(s.date) + '</div>' +
      '<div class="cv-val" style="color:' + (s[k] < 0 ? '#3182F6' : 'inherit') + '">' + won(s[k]) + '<small>원</small></div>' +
      '<div class="cv-sub">' + (d == null ? '첫 기록' : ((d >= 0 ? '▲ ' : '▼ ') + wonW(Math.abs(d)) + ' (' + pct(d / (Math.abs(prev[k]) || 1)) + ')')) +
        ' · 전체의 ' + (s[k] / share * 100).toFixed(1) + '%</div>' +
      '<div class="cv-spark">' + spark(f, k, Math.max(host.clientWidth || 300, 240), 92) + '</div>' +
      '<div class="cv-mini">' +
        '<div><span>기간 최고</span><b>' + won(peak[k]) + '</b><i>' + dateShort(peak.date) + '</i></div>' +
        '<div><span>기간 최저</span><b>' + won(low[k]) + '</b><i>' + dateShort(low.date) + '</i></div>' +
      '</div>' +
      '<div class="cv-list"><table><thead><tr><th>날짜</th><th>' + LABEL[k] + '</th><th>증감</th></tr></thead>' +
      '<tbody>' + listRows + '</tbody></table></div>';
  }

  /* ───────────── 연봉 ───────────── */
  function salaryTotal(r) {
    if (r.total != null) return r.total;
    if (r.incentive != null && r.pay != null) return r.pay + r.incentive;
    return r.pay != null ? r.pay : 0;
  }

  function renderSalary() {
    var host = $('salaryChart');
    var all = (DATA.salary || []).slice().sort(function (a, b) { return a.year - b.year; });
    var rows = all.filter(function (r) { return r.pay != null; });
    var W = Math.max(host.clientWidth || 300, 260), H = 168;
    var pad = { l: 6, r: 6, t: 22, b: 24 };
    var max = Math.max(1, Math.max.apply(null, rows.map(salaryTotal))) * 1.16;
    var bw = (W - pad.l - pad.r) / Math.max(rows.length, 1);
    var defs = '', g = '';
    g += '<line x1="' + pad.l + '" x2="' + (W - pad.r) + '" y1="' + (H - pad.b) + '" y2="' + (H - pad.b) + '" stroke="#EDF0F4"/>';
    rows.forEach(function (r, i) {
      var latest = i === rows.length - 1;
      var total = salaryTotal(r);
      var inc = r.incentive != null ? Math.max(0, r.incentive) : 0;
      var bh = (H - pad.t - pad.b) * (total / max);
      var ih = total > 0 ? bh * (Math.min(inc, total) / total) : 0;
      var x = pad.l + i * bw + bw * 0.18, w = bw * 0.64, y = H - pad.b - bh;
      var cid = 'salClip' + i;
      defs += '<clipPath id="' + cid + '"><rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="6"/></clipPath>';
      g += '<g clip-path="url(#' + cid + ')">';
      g += '<rect x="' + x.toFixed(1) + '" y="' + (y + ih).toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + Math.max(0, bh - ih + 0.6).toFixed(1) + '" fill="' + (latest ? '#3182F6' : '#C9DCFA') + '"/>';
      if (ih > 0) g += '<rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + (ih + 0.6).toFixed(1) + '" fill="' + (latest ? '#FFB020' : '#FFD48A') + '"/>';
      g += '</g>';
      g += '<text x="' + (x + w / 2).toFixed(1) + '" y="' + (y - 6).toFixed(1) + '" text-anchor="middle" font-size="9" font-weight="700" fill="#4E5968">' + Math.round(total / 1e4).toLocaleString() + '</text>';
      g += '<text x="' + (x + w / 2).toFixed(1) + '" y="' + (H - pad.b + 15) + '" text-anchor="middle" font-size="9.5" font-weight="' + (latest ? '700' : '400') + '" fill="' + (latest ? '#3182F6' : '#A3ACB9') + '">' + r.year + '</text>';
    });
    host.innerHTML = '<svg width="100%" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '">' + defs + g + '</svg>' +
      '<div class="sal-legend"><span><i style="background:#3182F6"></i>연봉</span>' +
      '<span><i style="background:#FFB020"></i>인센티브</span>' +
      '<span class="unit">위 숫자 = 총수령 (만원)</span></div>';

    $('salaryList').innerHTML = all.map(function (r, i) {
      var latest = i === all.length - 1;
      return '<div class="sal' + (latest ? ' latest' : '') + '"><div class="sal-y">' + r.year + '</div>' +
        '<div class="sal-m"><div class="sal-cols">' +
          '<div class="sal-col"><span>연봉</span><b>' + (r.pay != null ? num(r.pay) : '–') + '</b></div>' +
          '<div class="sal-col"><span>인센티브</span><b>' + (r.incentive != null ? num(r.incentive) : '–') + '</b></div>' +
          '<div class="sal-col tot"><span>총수령</span><b>' + (r.total != null ? num(r.total) : (r.incentive === null ? '–' : num(salaryTotal(r)))) + '</b></div>' +
        '</div>' +
        (r.change ? '<div class="sal-chg">' + r.change + '</div>' : '') +
      '</div></div>';
    }).join('');
    if ($('salaryDesc')) {
      $('salaryDesc').textContent = rows.length
        ? rows[0].year + '–' + rows[rows.length - 1].year + '년 · 연봉·인센티브·총수령 (단위 원)'
        : '기록 없음';
    }
  }

  /* ───────────── 판독 노트 ───────────── */
  function renderNotes() {
    var p = [
      '노트 한 권에 <b>2021년 5월부터 2026년 11월까지 50번의 자산 점검</b>이 날짜별로 기록돼 있습니다. 각 페이지의 손글씨 Total을 기준으로 집계하고, 항목 합계와 어긋나는 금액은 <b>‘기타·조정’</b>으로 표시했습니다.',
      '<b>우리사주</b>는 하이브 주식입니다. 2021년 428주 → 2022년 506주(본인 301주 + 가족 명의 205주) → 2026년 264주로 줄었고, 단가는 11.25만원(2022년 10월 저점)에서 38.2만원(2026년 1월)까지 움직였습니다.',
      '2022년 6월부터 2023년 2월까지는 <b>우리사주 대출 5,313만원</b>이 별도로 차감돼 있습니다. 이때부터 기록 방식이 바뀌어 2022년 4월(1억 1,420만원)에서 6월(8,452만원)로 크게 떨어지는 것처럼 보이는 구간이 있습니다. 주가가 17만원 아래로 내려간 2022년 하반기에는 우리사주 순액이 마이너스로 표시됩니다.',
      '<b>2023년 3월</b>에 청약 계좌 4,500만원이 빠지고 우리사주 대출이 정리되면서 자산 규모가 한 단계 낮아졌다가, 이후 저축·투자로 다시 쌓입니다.',
      '<b>2026년 1월 25일</b> 재산상속 2,900만원이 들어와 1억 9,458만원으로 정점을 찍었고, 이후 우리사주 주가 하락으로 2026년 11월 1일 1억 4,983만원입니다. 같은 페이지에 <b>퇴직금 2,600만원</b> 메모가 있어 반영 시 약 1억 6,584만원입니다.',
      '2024-02-18, 2025-12-16 두 기록은 필기 Total과 항목 합계가 600만원 이상 차이 나 <b>항목 합계를 채택</b>했습니다(엑셀 비고 참조). 2024년 12월~2025년 2월 구간은 노트에 적히지 않은 계좌가 약 300~400만원 있는 것으로 보입니다.'
    ];
    $('notes').innerHTML = p.map(function (t) { return '<p>' + t + '</p>'; }).join('');
  }

  /* ───────────── 공통 ───────────── */
  function applySelection(idx) {
    if (!S[idx]) return;
    selected = idx;
    syncMain();
    renderDonut();
    renderComp();
    renderSnapList();
    renderCatView();
  }

  function renderAll() {
    renderTabs();
    renderKpis();
    renderMain();
    renderCatChart();
    renderDonut();
    renderComp();
    renderSnapList();
    renderCatTabs();
    renderCatView();
    renderSalary();
    renderNotes();
  }

  /* ───────────── 이벤트 ───────────── */
  $('keypad').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-k]');
    if (!b) return;
    var k = b.dataset.k;
    if (k === 'back') backspace(); else push(k);
  });

  document.addEventListener('keydown', function (e) {
    if (!DATA) {
      if (/^[0-9]$/.test(e.key)) { push(e.key); e.preventDefault(); }
      else if (e.key === 'Backspace') { backspace(); e.preventDefault(); }
      else if (e.key === 'Enter' && buf.length) { tryUnlock(); e.preventDefault(); }
    } else if (e.key === 'Escape') {
      lockApp();
    }
  });

  $('lockBtn').addEventListener('click', lockApp);

  $('snapList').addEventListener('click', function (e) {
    var row = e.target.closest('.srow');
    if (!row) return;
    var i = +row.dataset.i;
    applySelection(i);
    var opened = $('snapList').querySelector('.snap.open');
    if (opened) {
      var r = opened.getBoundingClientRect();
      if (r.top < 0 || r.top > window.innerHeight - 120) {
        opened.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  });

  $('catView').addEventListener('click', function (e) {
    var tr = e.target.closest('tr[data-date]');
    if (!tr) return;
    var i = S.findIndex(function (z) { return z.date === tr.dataset.date; });
    if (i >= 0) applySelection(i);
  });

  var hiddenAt = 0;
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden') { hiddenAt = Date.now(); }
    else if (hiddenAt) {
      var away = Date.now() - hiddenAt;
      hiddenAt = 0;
      if (DATA && away > 10 * 60 * 1000) lockApp();
    }
  });

  var rz = 0;
  window.addEventListener('resize', function () {
    clearTimeout(rz);
    rz = setTimeout(function () {
      if (!DATA) return;
      renderMain();
      renderCatChart();
      renderSalary();
      renderCatView();
    }, 140);
  });
  window.addEventListener('orientationchange', function () {
    setTimeout(function () {
      if (!DATA) return;
      renderMain(); renderCatChart(); renderSalary(); renderCatView();
    }, 320);
  });

  // 서비스 워커 (오프라인 셸)
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('sw.js').catch(function () {});
    });
  }

  paintDots();
})();
