(() => {
  const source = 'https://eur-lex.europa.eu/eli/reg/2024/1689';
  const requests = [
    ['System record and intended purpose', 'Internal prompt', 'System brief · rev 4'],
    ['Accountable owner and department', 'Internal prompt', 'Ownership register · Nov'],
    ['Human oversight notes', 'Internal prompt', 'Oversight notes · rev 2'],
    ['Risk identification and mitigation', 'Article 9 prompt', 'Risk review · cycle 04'],
    ['Data governance and quality notes', 'Article 10 prompt', 'Data quality memo · rev 3'],
    ['Technical documentation', 'Article 11 prompt', 'Technical file · rev 5'],
    ['Operational event records', 'Article 12 prompt', 'Event retention note · rev 1'],
    ['Information for deployers', 'Article 13 prompt', 'Deployer guide · rev 2'],
    ['Human oversight safeguards', 'Article 14 prompt', 'Oversight procedure · rev 4'],
    ['Accuracy, robustness and security tests', 'Article 15 prompt', 'Test report · 2026 Q3'],
    ['Transparency review for interactions', 'Article 50 prompt', 'Transparency assessment · rev 2'],
    ['Model evaluation method', 'Internal review item', 'Evaluation protocol · rev 2'],
    ['Supplier and model-provider review', 'Internal review item', 'Provider review · Nov'],
    ['Data-source inventory', 'Internal review item', 'Source register · rev 6'],
    ['Change and release history', 'Internal review item', 'Release register · rev 3'],
    ['Fallback and rollback procedure', 'Internal review item', 'Rollback playbook · rev 1'],
    ['Incident response contacts', 'Internal review item', null],
    ['Training record for reviewers', 'Internal review item', 'Reviewer training · Q3'],
    ['Retention and deletion notes', 'Internal review item', null],
    ['Independent review notes', 'Internal review item', null],
  ].map(([title, reference, file], index) => ({
    id: index + 1,
    title,
    reference,
    file,
    attached: Boolean(file),
    owner: ['Alex Morgan', 'Jordan Lee', 'Riley Chen'][index % 3],
    source: reference.startsWith('Article ') ? source : null,
  }));

  const systems = [
    { id: 'CG-017', mark: 'C', name: 'Candidate review assistant', purpose: 'Summarizes application materials for recruiter review.', team: 'People Operations', state: 'Pilot · review in progress', coverage: '85%' },
    { id: 'CG-024', mark: 'S', name: 'Support response assistant', purpose: 'Drafts suggested answers from approved help content.', team: 'Customer Operations', state: 'Production · human review', coverage: '64%' },
    { id: 'CG-031', mark: 'F', name: 'Forecasting service', purpose: 'Estimates weekly demand for internal planning.', team: 'Operations', state: 'Development · scoped', coverage: '38%' },
    { id: 'CG-039', mark: 'D', name: 'Document search helper', purpose: 'Retrieves internal policy references for staff.', team: 'Legal Operations', state: 'Discovery · inventory only', coverage: '—' },
  ];

  const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[character]);

  const fileList = document.getElementById('request-list');
  const search = document.getElementById('evidence-search');
  const empty = document.getElementById('list-empty');
  let activeFilter = 'all';

  const renderRequests = () => {
    const query = (search?.value || '').trim().toLowerCase();
    const visible = requests.filter(item => {
      const matchesStatus = activeFilter === 'all' || !item.attached;
      const matchesQuery = `${item.title} ${item.reference} ${item.file || ''} ${item.owner}`.toLowerCase().includes(query);
      return matchesStatus && matchesQuery;
    });
    if (fileList) fileList.innerHTML = visible.map(item => `
      <article class="request-row">
        <div class="request-copy"><strong>${escapeHtml(item.title)}</strong><span>${escapeHtml(item.reference)}${item.source ? ` · <a href="${escapeHtml(item.source)}" target="_blank" rel="noopener noreferrer">Official source ↗</a>` : ''}</span></div>
        <div class="request-file">${item.attached ? `<span class="file-mark" aria-hidden="true">DOC</span><strong>${escapeHtml(item.file)}</strong>` : '<span class="file-mark file-mark-empty" aria-hidden="true">—</span><strong>Owner: ' + escapeHtml(item.owner) + '</strong>'}</div>
        <span class="request-status ${item.attached ? '' : 'is-missing'}">${item.attached ? 'In review' : 'Needs evidence'}</span>
      </article>`).join('');
    if (empty) empty.hidden = visible.length > 0;
  };

  const renderInventory = () => {
    const list = document.getElementById('inventory-list');
    if (!list) return;
    list.innerHTML = systems.map(system => `
      <article class="inventory-record">
        <span aria-hidden="true">${escapeHtml(system.mark)}</span>
        <div><h2>${escapeHtml(system.name)}</h2><p>${escapeHtml(system.purpose)} ${escapeHtml(system.team)}</p></div>
        <small>${escapeHtml(system.id)}<br />${escapeHtml(system.state)}<br />${escapeHtml(system.coverage)} evidence coverage</small>
      </article>`).join('');
  };

  const renderEvidenceLedger = () => {
    const list = document.getElementById('evidence-ledger');
    if (!list) return;
    list.innerHTML = requests.filter(item => item.attached).slice(0, 12).map(item => `
      <article class="ledger-row"><div><strong>${escapeHtml(item.file)}</strong><span>${escapeHtml(item.title)} · ${escapeHtml(item.reference)}</span><small>Candidate review assistant · Uploaded 14 Nov 2026 · Owner ${escapeHtml(item.owner)}</small></div><code>${item.source ? 'Source linked' : 'Internal prompt'}</code></article>`).join('');
  };

  document.querySelectorAll('[data-demo-view], [data-demo-view-link]').forEach(button => {
    button.addEventListener('click', () => {
      const view = button.dataset.demoView || button.dataset.demoViewLink;
      if (!['overview', 'inventory', 'evidence', 'audit'].includes(view)) return;
      document.querySelectorAll('[data-demo-panel]').forEach(panel => { panel.hidden = panel.dataset.demoPanel !== view; });
      document.querySelectorAll('[data-demo-view]').forEach(link => link.classList.toggle('is-current', link.dataset.demoView === view));
      if (view === 'evidence') {
        activeFilter = 'all';
        document.querySelectorAll('[data-filter]').forEach(filter => filter.classList.toggle('is-active', filter.dataset.filter === 'all'));
      }
      if (view === 'overview') renderRequests();
      window.scrollTo(0, 0);
    });
  });

  document.querySelectorAll('[data-filter]').forEach(button => {
    button.addEventListener('click', () => {
      activeFilter = button.dataset.filter === 'missing' ? 'missing' : 'all';
      document.querySelectorAll('[data-filter]').forEach(filter => filter.classList.toggle('is-active', filter === button));
      renderRequests();
    });
  });
  search?.addEventListener('input', renderRequests);
  renderRequests();
  renderInventory();
  renderEvidenceLedger();
})();
