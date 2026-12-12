"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const els = {
    total: $('total-packets'), accepted: $('accepted-packets'), rejected: $('rejected-packets'), replay: $('replay-attacks'),
    chartAccepted: $('chart-accepted'), chartRejected: $('chart-rejected'), chartTotal: $('chart-total'), table: $('event-table'),
    status: $('server-status'), connectionDot: $('connection-dot'), send: $('send-command'), replayBtn: $('replay-command'),
    vehicle: $('vehicle-id'), command: $('command'), result: $('command-result'), responseStrip: document.querySelector('.response-strip'),
    responseTime: $('response-time'), inspectorEmpty: $('inspector-empty'), packetDetails: $('packet-details'), toast: $('toast'), eventCount: $('event-count')
  };
  let busy = false, refreshing = false, chart = null, toastTimer = null;
  const fmt = (v) => Number(v || 0).toLocaleString();

  function clockTick() {
    const clock = $('ui-clock');
    if (clock) clock.textContent = new Date().toLocaleTimeString([], {hour12:false,hour:'2-digit',minute:'2-digit',second:'2-digit'});
  }
  clockTick(); setInterval(clockTick, 1000);

  function notify(message, kind = '') {
    if (!els.toast) return;
    els.toast.textContent = message;
    els.toast.className = `toast show ${kind}`.trim();
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { els.toast.className = 'toast'; }, 2800);
  }
  async function api(url, options = {}) {
    const response = await fetch(url, { ...options, headers: {'Content-Type':'application/json', ...(options.headers || {})} });
    let data;
    try { data = await response.json(); } catch { throw new Error(`Unexpected server response (${response.status})`); }
    return {response, data};
  }
  function setConnection(online) {
    if (els.status) { els.status.textContent = online ? 'BACKEND ONLINE' : 'BACKEND OFFLINE'; els.status.style.color = online ? 'var(--mint)' : 'var(--red)'; }
    if (els.connectionDot) { els.connectionDot.style.background = online ? 'var(--mint)' : 'var(--red)'; els.connectionDot.style.boxShadow = online ? '0 0 9px #5ef0bd88' : '0 0 9px #ff657a88'; }
  }
  function setMetric(el, value) {
    if (!el || !Number.isFinite(Number(value))) return;
    const next = fmt(value);
    if (el.textContent !== next) {
      el.textContent = next;
      if (el.animate && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) el.animate([{opacity:.45,transform:'translateY(4px)'},{opacity:1,transform:'translateY(0)'}], {duration:260,easing:'ease-out'});
    }
  }
  function initChart() {
    const canvas = $('packet-chart');
    if (!canvas || typeof Chart === 'undefined') return;
    chart = new Chart(canvas, {type:'doughnut',data:{labels:['Accepted','Rejected'],datasets:[{data:[0,0],backgroundColor:['#5ef0bd','#ff657a'],borderColor:'#101823',borderWidth:5,hoverOffset:7}]},options:{responsive:true,maintainAspectRatio:false,cutout:'79%',animation:{duration:350},plugins:{legend:{display:false},tooltip:{backgroundColor:'#101a27',borderColor:'#34475b',borderWidth:1,titleColor:'#eef4fb',bodyColor:'#9aadc1',padding:10}}}});
  }
  function renderEvents(events) {
    if (!els.table) return;
    els.table.replaceChildren();
    if (els.eventCount) els.eventCount.textContent = `${events.length} EVENTS`;
    if (!events.length) {
      const tr = els.table.insertRow(); const td = tr.insertCell(); td.colSpan = 5; td.className = 'empty-cell'; td.textContent = 'No telemetry events yet — transmit a command to start.'; return;
    }
    [...events].reverse().forEach((event) => {
      const tr = els.table.insertRow();
      [event.time,event.vehicle_id,event.command,event.status,event.reason].forEach((value, index) => {
        const td = tr.insertCell(); td.textContent = value == null ? '—' : String(value);
        if (index === 3) td.className = event.status === 'ACCEPTED' ? 'status-accepted' : 'status-rejected';
      });
    });
  }
  async function refresh() {
    if (refreshing) return; refreshing = true;
    try {
      const [s, e] = await Promise.all([api('/api/stats'), api('/api/events')]);
      if (!s.response.ok || !e.response.ok) throw new Error('Could not read dashboard APIs');
      const d = s.data || {}, events = Array.isArray(e.data) ? e.data : [];
      setMetric(els.total, d.total); setMetric(els.accepted, d.accepted); setMetric(els.rejected, d.rejected); setMetric(els.replay, d.replay_attacks);
      setMetric(els.chartAccepted, d.accepted); setMetric(els.chartRejected, d.rejected); setMetric(els.chartTotal, d.total);
      if (chart) { chart.data.datasets[0].data = [Number(d.accepted)||0, Number(d.rejected)||0]; chart.update(); }
      renderEvents(events); setConnection(true);
    } catch (error) { setConnection(false); console.error('Dashboard refresh failed:', error); }
    finally { refreshing = false; }
  }
  function showPacket(packet) {
    if (!packet || typeof packet !== 'object') return;
    if (els.inspectorEmpty) els.inspectorEmpty.hidden = true;
    if (els.packetDetails) els.packetDetails.hidden = false;
    const map = {'packet-vehicle':'vehicle_id','packet-command':'command','packet-sequence':'sequence_number','packet-timestamp':'timestamp_us','packet-nonce':'nonce','packet-auth':'auth_tag'};
    Object.entries(map).forEach(([id,key]) => { const node = $(id); if (node) node.textContent = packet[key] == null ? '—' : String(packet[key]); });
  }
  function resultMessage(message, kind) {
    if (els.result) els.result.textContent = message;
    if (els.responseStrip) els.responseStrip.classList.toggle('success', kind === 'success');
    if (els.responseStrip) els.responseStrip.classList.toggle('error', kind === 'error');
    if (els.responseTime) els.responseTime.textContent = new Date().toLocaleTimeString([], {hour12:false,hour:'2-digit',minute:'2-digit','second':'2-digit'});
  }
  async function runCommand(endpoint, payload, button) {
    if (busy || !button) return;
    busy = true; const original = button.innerHTML;
    [els.send,els.replayBtn].filter(Boolean).forEach(b => b.disabled = true);
    button.textContent = 'PROCESSING…';
    try {
      const {response,data} = await api(endpoint,{method:'POST',body:JSON.stringify(payload)});
      if (data.packet) showPacket(data.packet);
      const accepted = response.ok && data.accepted === true;
      const reason = data.reason || (accepted ? 'VALID_PACKET' : 'REQUEST_REJECTED');
      resultMessage(`${accepted ? 'ACCEPTED' : 'REJECTED'}  /  ${reason}`, accepted ? 'success' : 'error');
      notify(`${accepted ? 'Packet accepted' : 'Packet rejected'} · ${reason}`, accepted ? 'success' : 'error');
      await refresh();
    } catch (error) { resultMessage(`REQUEST ERROR / ${error.message}`,'error'); notify(error.message,'error'); }
    finally { button.innerHTML = original; [els.send,els.replayBtn].filter(Boolean).forEach(b => b.disabled = false); busy = false; }
  }
  if (els.send) els.send.addEventListener('click', () => {
    if (!els.vehicle || !els.command) return;
    runCommand('/api/send-command',{vehicle_id:els.vehicle.value,command:els.command.value},els.send);
  });
  if (els.replayBtn) els.replayBtn.addEventListener('click', () => {
    if (!els.vehicle) return;
    runCommand('/api/replay',{vehicle_id:els.vehicle.value},els.replayBtn);
  });
  const navLinks = [...document.querySelectorAll('.nav-link[href^="#"]')];
  navLinks.forEach(link => link.addEventListener('click', () => navLinks.forEach(item => item.classList.toggle('active',item === link))));
  if ('IntersectionObserver' in window && navLinks.length) {
    const targets = navLinks.map(link => document.querySelector(link.getAttribute('href'))).filter(Boolean);
    const observer = new IntersectionObserver(entries => {
      const entry = entries.filter(e => e.isIntersecting).sort((a,b)=>b.intersectionRatio-a.intersectionRatio)[0];
      if (entry) navLinks.forEach(link => link.classList.toggle('active',link.getAttribute('href') === `#${entry.target.id}`));
    },{rootMargin:'-18% 0px -68% 0px',threshold:[0,.15,.4]});
    targets.forEach(target => observer.observe(target));
  }
  initChart(); refresh(); setInterval(refresh,3000);
})();
