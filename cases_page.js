/* Registre : « Reported by the press », « Documented cases » (cases.json) et « AI agent accidents », trois listes et trois compteurs.
   Liens directs : register.html#cases et register.html#agents. Les filtres sont dans l'adresse, par exemple #cases&fc=CH&fm=2026-12 */
(() => {
  const $ = i => document.getElementById(i), press = $('reg'), cnt = $('cnt'), F = ['q', 'fr', 'fc', 'fm'].map($), keep = F.map(x => [x.innerHTML, x.oninput, x.onchange, x.value]);
  const RN = {EU: 'Europe', AM: 'Americas', AS: 'Asia', AF: 'Africa', OC: 'Oceania', ME: 'Middle East'}, STEP = 100, ALL = ['q', 'fr', 'fc', 'fm', 'fo', 'fk', 'fd'];
  let busy = false, g = '';   // étiquette choisie dans les chiffres : outil, fabricant, secteur, pays de l'attaquant ou année
  const esc = t => String(t ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`), N = s => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const mon = m => new Date(m + '-15T12:00:00Z').toLocaleString('en-GB', {month: 'long', year: 'numeric', timeZone: 'UTC'}), opt = (v, t) => `<option value="${esc(v)}">${esc(t)}</option>`;
  let D = null, tab = null, more = null, shown = STEP;
  function draw() {
    const [q, r, c, m] = F.map(x => x.value), o = $('fo').value, d = $('fd').value, k = $('fk').value, t = N(q);
    const L = D.rows.filter(x => (!g || (g.startsWith('d:') ? x[0].startsWith(g.slice(2)) : x[12].includes(g))) && (!r || x[3].some(z => z !== 'RU' && D.countries[z][1] === r)) && (!c || x[3].includes(c)) && (!m || x[0].startsWith(m)) && (!o || (o === 'key' ? x[7] : x[5] === o)) && (!k || x[6] === k) && (!d || (d === 'loss' ? x[11] : x[10].includes(d))) && (!t || N(x[2] + ' ' + x[4] + ' ' + x[8]).includes(t)));
    let cur = '', h = '<tr><th>Date</th><th>Case</th><th>Victims in</th><th>Role of AI</th></tr>';
    for (const x of L.slice(0, shown)) {
      if (x[0].slice(0, 7) !== cur) { cur = x[0].slice(0, 7); h += `<tr class="mh"><td colspan="4"><b>${esc(mon(cur))}</b></td></tr>`; }
      h += `<tr><td>${x[0].split('-').reverse().join('.')}</td><td><a href="case/${esc(x[1])}.html">${esc(x[2])}</a>${x[7] ? ' <b class="m">KEY CASE</b>' : ''}<br><span class="m">${esc(D.kinds[x[6]])} · ${esc(x[8])}${x[9] > 1 ? ` +${x[9] - 1}` : ''}${x[11] ? ` · Loss reported: ${esc(x[11])}` : ''}</span></td><td>${esc(x[4])}</td><td class="m">${esc(D.roles[x[5]])}</td></tr>`;
    }
    tab.innerHTML = h; cnt.textContent = `${L.length} case${L.length === 1 ? '' : 's'}`; more.hidden = L.length <= shown;
    $('fg').hidden = !g; $('fg').textContent = g ? `${g.startsWith('d:') ? g.slice(2) : D.tags[g]} ✕` : '';
    history.replaceState(null, '', '#cases' + ALL.filter(i => $(i).value).map(i => `&${i}=${encodeURIComponent($(i).value)}`).join('') + (g ? '&g=' + encodeURIComponent(g) : ''));
  }
  const change = () => { shown = STEP; draw(); };
  const acc = $('acc'), flt = $('q').closest('p'), pressF = $('fd').onchange;
  function mode(w) {
    const doc = w === 'doc';
    for (const [i, k] of [['s-doc', 'doc'], ['s-press', 'press'], ['s-acc', 'acc']]) if ($(i)) $(i).setAttribute('aria-pressed', w === k);
    if (acc) acc.hidden = w !== 'acc';
    flt.hidden = w === 'acc';
    for (const i of ['docnote', 'docstat', 'fo', 'fk']) $(i).hidden = !doc;
    $('fe').hidden = doc; if ($('fg') && !doc) $('fg').hidden = true;
    press.hidden = w !== 'press'; if (tab) tab.hidden = !doc; if (more && !doc) more.hidden = true;
    if (!doc) history.replaceState(null, '', w === 'acc' ? '#agents' : location.pathname);
  }
  async function docs() {
    const P = new URLSearchParams(location.hash.startsWith('#cases') ? location.hash.slice(6) : '');
    if (!D) {
      if (busy) return;
      busy = true; cnt.textContent = 'Loading…';
      try { const r = await fetch('cases.json'); if (!r.ok) throw 0; D = await r.json(); } catch (e) { cnt.textContent = 'The documented cases could not be loaded. Try again.'; return; } finally { busy = false; }
      tab = document.createElement('table'); tab.id = 'doc'; more = document.createElement('button'); more.className = 'b'; more.type = 'button'; more.textContent = 'Show more'; more.style.cssText = 'cursor:pointer;margin-top:14px';
      more.onclick = () => { shown += STEP; draw(); }; press.after(tab, more);
      const st = document.createElement('style'); st.textContent = '@media(max-width:640px){#doc,#doc tbody,#doc tr,#doc td{display:block}#doc th{display:none}#doc td{border:0;padding:1px 0;overflow-wrap:anywhere}#doc tr{padding:8px 0;border-bottom:1px solid #18202b}}'; document.head.append(st);
      $('fo').innerHTML = opt('', 'Any role of AI') + Object.entries(D.roles).map(([a, b]) => opt(a, b)).join('') + opt('key', 'Key cases only');
      $('fk').innerHTML = opt('', 'All types') + Object.entries(D.kinds).map(([a, b]) => opt(a, b)).join(''); $('fo').onchange = $('fk').onchange = change;
      const b = document.createElement('button'); b.id = 'fg'; b.type = 'button'; b.className = 'b'; b.title = 'Remove this filter'; b.style.cursor = 'pointer'; b.onclick = () => { g = ''; change(); }; cnt.before(b);
    }
    F[1].innerHTML = opt('', 'World') + [...new Set(Object.entries(D.countries).filter(([c]) => c !== 'RU').map(([, v]) => v[1]))].filter(Boolean).sort().map(x => opt(x, RN[x] || x)).join('');
    F[2].innerHTML = opt('', 'All countries') + Object.entries(D.countries).map(([c, v]) => opt(c, v[0])).join('');
    F[3].innerHTML = opt('', 'All months') + [...new Set(D.rows.map(x => x[0].slice(0, 7)))].map(m => opt(m, mon(m))).join('');
    F[0].value = ''; F[0].oninput = change; F.slice(1).forEach(x => { x.onchange = change; });
    $('fd').value = ''; $('fd').onchange = change;
    ALL.forEach(i => { $(i).value = P.get(i) || ''; if ($(i).selectedIndex === -1) $(i).value = ''; });
    g = P.get('g') || ''; if (!/^d:\d{4}$/.test(g) && !D.tags[g]) g = '';
    mode('doc'); change();
    if ([...P].length) flt.scrollIntoView();
  }
  function back() { F.forEach((x, i) => { if (i) x.innerHTML = keep[i][0]; x.oninput = keep[i][1]; x.onchange = keep[i][2]; x.value = ''; }); $('fd').value = $('fe').value = ''; $('fd').onchange = pressF; mode('press'); (F[0].oninput || (() => {}))(); }
  $('s-doc').onclick = docs; $('s-press').onclick = back;
  if ($('s-acc')) $('s-acc').onclick = () => mode('acc');
  addEventListener('hashchange', () => { if (location.hash.startsWith('#cases')) docs(); });
  if (location.hash.startsWith('#cases')) docs(); else if (location.hash === '#agents' && acc) mode('acc');
})();
