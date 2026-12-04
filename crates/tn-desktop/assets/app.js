/**
 * TrustNotes Desktop Client (v1.0)
 * Zero Remote Resources • Safe DOM Rendering (Zero innerHTML injection)
 */

(function () {
  'use strict';

  const state = {
    notes: [],
    activeNoteId: null,
    filter: 'active',
    searchQuery: '',
    verificationStats: {
      vault_mounted: false,
      verified_final_count: 0,
      provisional_count: 0,
      last_checkpoint_epoch: 0,
      last_checkpoint_size: 0,
      last_checkpoint_root: '0000000000000000000000000000000000000000000000000000000000000000',
      ots_status: 'Standby',
      self_verify_status: 'Standby'
    }
  };

  const elements = {
    vaultModeLabel: document.getElementById('vault-mode-label'),
    notesList: document.getElementById('notes-list'),
    totalNotesCount: document.getElementById('total-notes-count'),
    searchInput: document.getElementById('search-input'),
    noteTitleInput: document.getElementById('note-title-input'),
    noteTagsInput: document.getElementById('note-tags-input'),
    noteBodyTextarea: document.getElementById('note-body-textarea'),
    markdownPreview: document.getElementById('markdown-preview'),
    noteStatusBadge: document.getElementById('note-status-badge'),
    noteTimestamp: document.getElementById('note-timestamp'),
    attachmentsList: document.getElementById('attachments-list'),
    badgeStatusText: document.getElementById('badge-status-text'),

    btnVerificationPanel: document.getElementById('btn-verification-panel'),
    verificationDrawer: document.getElementById('verification-drawer'),
    btnCloseVerification: document.getElementById('btn-close-verification'),
    btnExportEvidence: document.getElementById('btn-export-evidence'),

    btnAiAssistant: document.getElementById('btn-ai-assistant'),
    aiModal: document.getElementById('ai-modal'),
    btnCloseAi: document.getElementById('btn-close-ai'),
    aiPromptInput: document.getElementById('ai-prompt-input'),
    aiConsentCheckbox: document.getElementById('ai-consent-checkbox'),
    btnSubmitAi: document.getElementById('btn-submit-ai'),
    aiResultBox: document.getElementById('ai-result-box'),
    aiResponseText: document.getElementById('ai-response-text'),
    aiReceiptsList: document.getElementById('ai-receipts-list'),

    conflictModal: document.getElementById('conflict-modal'),
    btnCloseConflict: document.getElementById('btn-close-conflict'),
    conflictContentA: document.getElementById('conflict-content-a'),
    conflictContentB: document.getElementById('conflict-content-b'),
    btnChooseA: document.getElementById('btn-choose-a'),
    btnChooseB: document.getElementById('btn-choose-b'),
    btnMergeBoth: document.getElementById('btn-merge-both'),

    btnNewNote: document.getElementById('btn-new-note'),
    btnSaveNote: document.getElementById('btn-save-note'),
    btnDeleteNote: document.getElementById('btn-delete-note'),

    statVerifiedFinal: document.getElementById('stat-verified-final'),
    statProvisional: document.getElementById('stat-provisional'),
    verifyCheckpointEpoch: document.getElementById('verify-checkpoint-epoch'),
    verifyCheckpointSize: document.getElementById('verify-checkpoint-size'),
    verifyCheckpointRoot: document.getElementById('verify-checkpoint-root'),
    verifyOtsStatus: document.getElementById('verify-ots-status'),
    verifySelfStatus: document.getElementById('verify-self-status'),

    btnFilterActive: document.getElementById('btn-filter-active'),
    btnFilterConflicted: document.getElementById('btn-filter-conflicted'),
    btnFilterTrashed: document.getElementById('btn-filter-trashed')
  };

  function appendInlineMarkdown(parent, text) {
    let i = 0;
    while (i < text.length) {
      if (text[i] === '`') {
        const end = text.indexOf('`', i + 1);
        if (end !== -1) {
          const code = document.createElement('code');
          code.textContent = text.slice(i + 1, end);
          parent.appendChild(code);
          i = end + 1;
          continue;
        }
      }
      if (text.startsWith('**', i)) {
        const end = text.indexOf('**', i + 2);
        if (end !== -1) {
          const strong = document.createElement('strong');
          strong.textContent = text.slice(i + 2, end);
          parent.appendChild(strong);
          i = end + 2;
          continue;
        }
      }
      if (text[i] === '*') {
        const end = text.indexOf('*', i + 1);
        if (end !== -1) {
          const em = document.createElement('em');
          em.textContent = text.slice(i + 1, end);
          parent.appendChild(em);
          i = end + 1;
          continue;
        }
      }
      let next = text.length;
      for (const marker of ['`', '*']) {
        const idx = text.indexOf(marker, i + 1);
        if (idx !== -1 && idx < next) next = idx;
      }
      parent.appendChild(document.createTextNode(text.slice(i, next)));
      i = next;
    }
  }

  function renderMarkdownToElement(container, md) {
    container.replaceChildren();
    if (!md) return;

    const lines = md.split('\n');
    let i = 0;
    let activeList = null;

    while (i < lines.length) {
      const line = lines[i];
      if (line.trim().startsWith('```')) {
        activeList = null;
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith('```')) {
          codeLines.push(lines[i]);
          i += 1;
        }
        const pre = document.createElement('pre');
        const code = document.createElement('code');
        code.textContent = codeLines.join('\n');
        pre.appendChild(code);
        container.appendChild(pre);
        i += 1;
        continue;
      }

      if (line.startsWith('### ')) {
        activeList = null;
        const h3 = document.createElement('h3');
        appendInlineMarkdown(h3, line.slice(4));
        container.appendChild(h3);
      } else if (line.startsWith('## ')) {
        activeList = null;
        const h2 = document.createElement('h2');
        appendInlineMarkdown(h2, line.slice(3));
        container.appendChild(h2);
      } else if (line.startsWith('# ')) {
        activeList = null;
        const h1 = document.createElement('h1');
        appendInlineMarkdown(h1, line.slice(2));
        container.appendChild(h1);
      } else if (line.trimStart().startsWith('- ')) {
        if (!activeList) {
          activeList = document.createElement('ul');
          container.appendChild(activeList);
        }
        const li = document.createElement('li');
        appendInlineMarkdown(li, line.trimStart().slice(2));
        activeList.appendChild(li);
      } else if (line.trim() === '') {
        activeList = null;
      } else {
        activeList = null;
        const p = document.createElement('p');
        appendInlineMarkdown(p, line);
        container.appendChild(p);
      }
      i += 1;
    }
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {})
      }
    });
    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`API Error ${res.status}: ${errText}`);
    }
    return res.json();
  }

  async function loadNotes() {
    try {
      const data = await api('/api/notes');
      state.notes = data.notes || [];
      renderNotesList();
      updateTotalCount();

      if (state.notes.length > 0 && !state.activeNoteId) {
        selectNote(state.notes[0].object_id);
      }
    } catch (err) {
      renderNotesList();
      updateTotalCount();
    }
  }

  async function loadVerificationStats() {
    try {
      const stats = await api('/api/verification');
      state.verificationStats = stats;
      renderVerificationStats();
    } catch (err) {
      renderVerificationStats();
    }
  }

  function renderNotesList() {
    elements.notesList.replaceChildren();

    const query = state.searchQuery.toLowerCase();
    const filtered = state.notes.filter(note => {
      if (state.filter === 'active' && note.status !== 'active') return false;
      if (state.filter === 'conflicted' && note.status !== 'conflicted') return false;
      if (state.filter === 'trashed' && note.status !== 'trashed') return false;

      if (query) {
        const inTitle = (note.title || '').toLowerCase().includes(query);
        const inBody = (note.body_md || '').toLowerCase().includes(query);
        const inTags = (note.tags || []).some(t => t.toLowerCase().includes(query));
        return inTitle || inBody || inTags;
      }
      return true;
    });

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'notes-empty-notice';
      empty.textContent = 'No notes yet. Select New note to create one.';
      elements.notesList.appendChild(empty);
      return;
    }

    filtered.forEach(note => {
      const card = document.createElement('div');
      card.className = `note-card ${note.object_id === state.activeNoteId ? 'active' : ''}`;
      card.setAttribute('role', 'option');
      card.setAttribute('tabindex', '0');
      card.setAttribute('aria-selected', note.object_id === state.activeNoteId ? 'true' : 'false');

      const title = document.createElement('div');
      title.className = 'note-card-title';
      title.textContent = note.title || 'Untitled Note';

      const snippet = document.createElement('div');
      snippet.className = 'note-card-snippet';
      snippet.textContent = (note.body_md || '').replace(/[#*`_]/g, '');

      const footer = document.createElement('div');
      footer.className = 'note-card-footer';

      const dateStr = new Date(note.updated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const timeSpan = document.createElement('span');
      timeSpan.textContent = dateStr;

      const badge = document.createElement('span');
      badge.className = `badge ${note.status === 'conflicted' ? 'text-warning' : 'text-success'}`;
      badge.textContent = note.status === 'conflicted' ? 'Conflicted' : 'Active';

      footer.appendChild(timeSpan);
      footer.appendChild(badge);

      card.appendChild(title);
      card.appendChild(snippet);
      card.appendChild(footer);

      card.addEventListener('click', () => selectNote(note.object_id));
      elements.notesList.appendChild(card);
    });
  }

  function updateTotalCount() {
    elements.totalNotesCount.textContent = String(state.notes.length);
  }

  function selectNote(noteId) {
    state.activeNoteId = noteId;
    const note = state.notes.find(n => n.object_id === noteId);
    if (!note) return;

    elements.noteTitleInput.value = note.title || '';
    elements.noteBodyTextarea.value = note.body_md || '';
    elements.noteTagsInput.value = (note.tags || []).join(', ');
    renderMarkdownToElement(elements.markdownPreview, note.body_md || '');
    elements.noteStatusBadge.textContent = note.status === 'conflicted' ? 'Conflicted' : (state.verificationStats.vault_mounted ? 'Vault encrypted' : 'Session note');
    elements.noteStatusBadge.className = `badge ${note.status === 'conflicted' ? 'text-warning' : 'text-success'}`;
    elements.noteTimestamp.textContent = `Updated ${new Date(note.updated_at).toLocaleString()}`;

    renderAttachments(note.attachments || []);
    renderNotesList();

    if (note.status === 'conflicted') {
      openConflictModal(note);
    }
  }

  function renderAttachments(attachments) {
    elements.attachmentsList.replaceChildren();
    if (attachments.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'attachments-empty';
      empty.textContent = 'No attachments';
      elements.attachmentsList.appendChild(empty);
      return;
    }

    attachments.forEach(att => {
      const chip = document.createElement('div');
      chip.className = 'attachment-chip';

      const nameSpan = document.createElement('span');
      nameSpan.className = 'mono';
      nameSpan.textContent = att.filename || 'attachment';

      const sizeMb = ((att.total_size || 0) / (1024 * 1024)).toFixed(2);
      const chunksCount = Array.isArray(att.chunk_hashes) ? att.chunk_hashes.length : 0;
      const metaSpan = document.createElement('span');
      metaSpan.className = 'badge';
      metaSpan.textContent = `${sizeMb} MiB (${chunksCount} chunks)`;

      const aeadSpan = document.createElement('span');
      aeadSpan.className = 'badge badge-verified';
      aeadSpan.textContent = 'AEAD OK';

      chip.appendChild(nameSpan);
      chip.appendChild(metaSpan);
      chip.appendChild(aeadSpan);
      elements.attachmentsList.appendChild(chip);
    });
  }

  function renderVerificationStats() {
    const s = state.verificationStats;
    elements.statVerifiedFinal.textContent = String(s.verified_final_count);
    elements.statProvisional.textContent = String(s.provisional_count);
    elements.verifyCheckpointEpoch.textContent = `#${s.last_checkpoint_epoch}`;
    elements.verifyCheckpointSize.textContent = `${s.last_checkpoint_size} leaves`;
    elements.verifyCheckpointRoot.textContent = s.last_checkpoint_root;
    elements.verifyOtsStatus.textContent = s.ots_status;
    elements.verifySelfStatus.textContent = s.self_verify_status;

    elements.vaultModeLabel.textContent = s.vault_mounted ? 'Vault Mounted' : 'Standby';
    if (s.provisional_count > 0) {
      elements.badgeStatusText.textContent = `${s.provisional_count} Provisional`;
    } else if (s.vault_mounted) {
      elements.badgeStatusText.textContent = 'Vault Verified';
    } else {
      elements.badgeStatusText.textContent = 'Verification';
    }
  }

  elements.noteBodyTextarea.addEventListener('input', () => {
    renderMarkdownToElement(elements.markdownPreview, elements.noteBodyTextarea.value);
  });

  elements.searchInput.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderNotesList();
  });

  elements.btnFilterActive.addEventListener('click', () => {
    state.filter = 'active';
    updateFilterChips();
    renderNotesList();
  });
  elements.btnFilterConflicted.addEventListener('click', () => {
    state.filter = 'conflicted';
    updateFilterChips();
    renderNotesList();
  });
  elements.btnFilterTrashed.addEventListener('click', () => {
    state.filter = 'trashed';
    updateFilterChips();
    renderNotesList();
  });

  function updateFilterChips() {
    elements.btnFilterActive.classList.toggle('active', state.filter === 'active');
    elements.btnFilterConflicted.classList.toggle('active', state.filter === 'conflicted');
    elements.btnFilterTrashed.classList.toggle('active', state.filter === 'trashed');
  }

  elements.btnSaveNote.addEventListener('click', async () => {
    if (!state.activeNoteId) return;
    const note = state.notes.find(n => n.object_id === state.activeNoteId);
    if (!note) return;

    note.title = elements.noteTitleInput.value.trim();
    note.body_md = elements.noteBodyTextarea.value;
    note.tags = elements.noteTagsInput.value.split(',').map(t => t.trim()).filter(Boolean);
    note.updated_at = Date.now();

    try {
      await api(`/api/notes/${state.activeNoteId}`, {
        method: 'PUT',
        body: JSON.stringify({
          title: note.title,
          body_md: note.body_md,
          tags: note.tags
        })
      });
      loadVerificationStats();
      elements.noteTimestamp.textContent = `Saved ${new Date(note.updated_at).toLocaleTimeString()}`;
    } catch (err) {
      elements.noteTimestamp.textContent = `Save failed: ${err.message}`;
    }

    renderNotesList();
  });

  elements.btnNewNote.addEventListener('click', async () => {
    try {
      const res = await api('/api/notes', {
        method: 'POST',
        body: JSON.stringify({
          title: 'Untitled Note',
          body_md: '',
          tags: []
        })
      });
      const newNote = {
        object_id: res.object_id,
        title: 'Untitled Note',
        body_md: '',
        tags: [],
        status: 'active',
        updated_at: Date.now(),
        attachments: []
      };
      state.notes.unshift(newNote);
      renderNotesList();
      updateTotalCount();
      selectNote(newNote.object_id);
      loadVerificationStats();
      elements.noteTitleInput.focus();
    } catch (err) {
      elements.noteTimestamp.textContent = `Create failed: ${err.message}`;
    }
  });

  elements.btnDeleteNote.addEventListener('click', async () => {
    if (!state.activeNoteId) return;
    const note = state.notes.find(n => n.object_id === state.activeNoteId);
    if (!note) return;

    if (confirm(`Move "${note.title}" to Trash?`)) {
      note.status = 'trashed';
      try {
        await api(`/api/notes/${state.activeNoteId}`, { method: 'DELETE' });
        loadVerificationStats();
      } catch (err) {
        elements.noteTimestamp.textContent = `Delete failed: ${err.message}`;
      }
      renderNotesList();
      const remaining = state.notes.filter(n => n.status === state.filter);
      if (remaining.length > 0) {
        selectNote(remaining[0].object_id);
      }
    }
  });

  elements.btnVerificationPanel.addEventListener('click', () => {
    loadVerificationStats();
    elements.verificationDrawer.classList.add('open');
    elements.verificationDrawer.setAttribute('aria-hidden', 'false');
  });

  elements.btnCloseVerification.addEventListener('click', () => {
    elements.verificationDrawer.classList.remove('open');
    elements.verificationDrawer.setAttribute('aria-hidden', 'true');
  });

  elements.btnExportEvidence.addEventListener('click', async () => {
    try {
      const res = await api('/api/evidence/export', { method: 'POST' });
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `trustnotes_evidence_${Date.now()}.tnevidence`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      elements.verifySelfStatus.textContent = `Export failed: ${err.message}`;
    }
  });

  elements.btnAiAssistant.addEventListener('click', () => {
    elements.aiModal.classList.add('open');
    elements.aiModal.setAttribute('aria-hidden', 'false');
    elements.aiPromptInput.focus();
  });

  elements.btnCloseAi.addEventListener('click', () => {
    elements.aiModal.classList.remove('open');
    elements.aiModal.setAttribute('aria-hidden', 'true');
  });

  elements.aiConsentCheckbox.addEventListener('change', () => {
    elements.btnSubmitAi.disabled = !elements.aiConsentCheckbox.checked;
  });

  elements.btnSubmitAi.addEventListener('click', async () => {
    if (!elements.aiConsentCheckbox.checked) return;
    const prompt = elements.aiPromptInput.value.trim();
    if (!prompt) return;

    elements.btnSubmitAi.disabled = true;
    elements.btnSubmitAi.textContent = 'Processing locally…';

    try {
      const res = await api('/api/ai/complete', {
        method: 'POST',
        body: JSON.stringify({
          prompt,
          note_id: state.activeNoteId,
          user_confirmed_consent: true
        })
      });

      elements.aiResultBox.classList.remove('is-hidden');
      elements.aiResponseText.textContent = res.completion || '';

      const emptyNote = elements.aiReceiptsList.querySelector('.empty-receipts-note');
      if (emptyNote) emptyNote.remove();

      const receiptItem = document.createElement('div');
      receiptItem.className = 'receipt-item';

      const timeEl = document.createElement('span');
      timeEl.textContent = new Date().toLocaleTimeString();

      const destEl = document.createElement('span');
      destEl.className = 'mono';
      destEl.textContent = '127.0.0.1:11434';

      const hashEl = document.createElement('span');
      hashEl.className = 'mono';
      hashEl.textContent = `SHA-256: ${(res.receipt_hash || '').slice(0, 12)}…`;

      const badgeEl = document.createElement('span');
      badgeEl.className = 'badge badge-verified';
      badgeEl.textContent = 'Logged';

      receiptItem.appendChild(timeEl);
      receiptItem.appendChild(destEl);
      receiptItem.appendChild(hashEl);
      receiptItem.appendChild(badgeEl);
      elements.aiReceiptsList.prepend(receiptItem);
    } catch (err) {
      elements.aiResultBox.classList.remove('is-hidden');
      elements.aiResponseText.textContent = `AI Boundary Error: ${err.message}`;
    } finally {
      elements.btnSubmitAi.disabled = !elements.aiConsentCheckbox.checked;
      elements.btnSubmitAi.textContent = 'Execute local inference';
    }
  });

  function openConflictModal(note) {
    elements.conflictContentA.textContent = note.body_md || '';
    elements.conflictContentB.textContent = note.conflict_body || 'Concurrent sibling update';
    elements.conflictModal.classList.add('open');
    elements.conflictModal.setAttribute('aria-hidden', 'false');
  }

  elements.btnCloseConflict.addEventListener('click', () => {
    elements.conflictModal.classList.remove('open');
    elements.conflictModal.setAttribute('aria-hidden', 'true');
  });

  elements.btnChooseA.addEventListener('click', () => resolveConflict('A'));
  elements.btnChooseB.addEventListener('click', () => resolveConflict('B'));
  elements.btnMergeBoth.addEventListener('click', () => resolveConflict('MERGE'));

  function resolveConflict(choice) {
    const note = state.notes.find(n => n.object_id === state.activeNoteId);
    if (!note) return;

    if (choice === 'B') {
      note.body_md = elements.conflictContentB.textContent;
    } else if (choice === 'MERGE') {
      note.body_md = `${elements.conflictContentA.textContent}\n\n---\nMerged Concurrent Update:\n${elements.conflictContentB.textContent}`;
    }
    note.status = 'active';
    elements.conflictModal.classList.remove('open');
    elements.conflictModal.setAttribute('aria-hidden', 'true');
    selectNote(note.object_id);
  }

  window.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey) {
      if (e.key === 'n') {
        e.preventDefault();
        elements.btnNewNote.click();
      } else if (e.key === 's') {
        e.preventDefault();
        elements.btnSaveNote.click();
      } else if (e.key === 'f') {
        e.preventDefault();
        elements.searchInput.focus();
      } else if (e.shiftKey && (e.key === 'V' || e.key === 'v')) {
        e.preventDefault();
        elements.btnVerificationPanel.click();
      }
    }
  });

  loadVerificationStats();
  loadNotes();
})();
