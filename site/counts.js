/* Accueil d'AI Threat Watch : un clic sur un chiffre ouvre ce qui est compté ; période gardée dans le navigateur ; filtre par rôle de l'IA.
   Utilise P, GEN, inE, inK, apply() du script de la page. */
(() => {
  'use strict';
  const $ = (s, el = document) => el.querySelector(s), $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])), fmt = n => Number(n).toLocaleString('en-GB');
  const boxes = $$('#kpis .kpi'); if (!boxes.length) return;
  const story = i => { const a = $('a.title', i); return [i.dataset.h, a.href, a.textContent, $('.sub', i).textContent]; };
  const stories = f => $$('#ailist .it').filter(i => inE(i) && f(i)).map(story).sort((a, b) => b[0].localeCompare(a[0]));
  const flaws = f => $$('#aicves tbody tr[data-d]').filter(r => inK(r.dataset.d) && f(r)).map(r => [r.dataset.d, $('a', r).href, `${$('a', r).textContent} · ${$('b', r).textContent}`, +r.dataset.c ? `CVSS ${r.dataset.c}` : 'CVSS not published yet']).sort((a, b) => b[0].localeCompare(a[0]));
  const LISTS = [
    [() => stories(() => true), '#news', 'Latest stories'], [() => stories(i => i.dataset.t === 'attack'), 'register.html', 'Register of attacks'],
    [() => flaws(() => true), '#cves', 'Vulnerabilities section'], [() => flaws(r => +r.dataset.c >= 9), '#cves', 'Vulnerabilities section'], [() => flaws(r => r.dataset.x === '1'), '#cves', 'Vulnerabilities section']];
  function open(label, total, rows, more, moreTxt) {
    let d = $('#cnt-dlg'), n = 50;
    if (!d) {
      d = document.createElement('dialog'); d.id = 'cnt-dlg'; d.setAttribute('aria-labelledby', 'cnt-h'); document.body.appendChild(d);
      d.addEventListener('click', e => { if (e.target === d || e.target.closest('a[href^="#"],.cnt-x')) d.close(); });
    }
    const li = r => `<li><time>${new Date(r[0]).toLocaleDateString('en-GB', {day: '2-digit', month: 'short'})}</time><div>${/^https?:/.test(r[1]) ? `<a href="${esc(r[1])}" target="_blank" rel="noopener">${esc(r[2])}</a>` : `<b>${esc(r[2])}</b>`}<span>${esc(r[3])}</span></div></li>`;
    const draw = () => {
      d.innerHTML = `<button class="cnt-x" type="button" aria-label="Close">✕</button><h3 id="cnt-h">${esc(label)}: ${fmt(total)}</h3>${rows.length < total ? `<p class="hint">${fmt(rows.length)} of ${fmt(total)} are listed here: the page keeps the first flaws of the table only.</p>` : ''}
        ${rows.length ? `<ol>${rows.slice(0, n).map(li).join('')}</ol>` : '<p class="hint">Nothing counted in this period.</p>'}
        <div class="cnt-act">${rows.length > n ? `<button class="more cnt-more" type="button">Show more (${fmt(rows.length - n)} left)</button>` : ''}<a class="more" href="${esc(more)}">${esc(moreTxt)} →</a></div>`;
      const b = $('.cnt-more', d); if (b) b.onclick = () => { const y = $('ol', d).scrollTop; n += 100; draw(); $('ol', d).scrollTop = y; };
    };
    draw(); d.showModal();
  }
  boxes.forEach((el, i) => {
    if (!LISTS[i]) return;
    el.setAttribute('role', 'button'); el.setAttribute('aria-haspopup', 'dialog'); el.tabIndex = 0; el.title = 'Show what is counted';
    el.onclick = () => open($('.l', el).textContent, +$('.v', el).textContent, LISTS[i][0](), LISTS[i][1], LISTS[i][2]);
    el.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); el.onclick(); } };
  });
  /* période : gardée à la visite suivante et transmise au dashboard */
  const dash = () => $$('a[href^="dashboard.html"]').forEach(a => a.setAttribute('href', 'dashboard.html' + ([7, 14, 30, 90].includes(P) ? '?days=' + P : '')));
  /* rôle de l'IA : nombre d'attaques de la période sur chaque bouton */
  const seg = $('#airole');
  const roles = () => { if (!seg) return; const c = {}; $$('#ailist .it[data-r]').forEach(i => { if (inE(i)) c[i.dataset.r] = (c[i.dataset.r] || 0) + 1; }); $$('button', seg).forEach(b => { $('i', b).textContent = fmt(c[b.dataset.v] || 0); }); };
  $('#period').addEventListener('click', e => { if (e.target.closest('button')) { try { localStorage.setItem('ew_period', P); } catch (x) {} dash(); roles(); } });
  try { const v = localStorage.getItem('ew_period'), b = v && $(`#period button[data-v="${+v}"]`); if (b && +v !== P) b.click(); } catch (x) {}
  dash(); roles();
})();
