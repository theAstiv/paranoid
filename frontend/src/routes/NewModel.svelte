<script>
  import { onMount } from 'svelte'
  import { push, link, querystring } from 'svelte-spa-router'
  import Wizard from '../components/Wizard.svelte'
  import PreFlightPanel from '../components/PreFlightPanel.svelte'
  import CheckMark from '../components/CheckMark.svelte'
  import { createModel, subscribeToRun, listCodeSources, analyzeBundle } from '../lib/api.js'
  import { getModel } from '../lib/api.js'
  import { checkMermaidSource } from '../lib/mermaid_check.js'
  import { loadDraft, saveDraft, clearDraft } from '../lib/wizard_draft.js'
  import { notify, pipelineEvents, pipelineRunning, threats, currentModel, abortRun, config, currentProject, currentUser } from '../lib/stores.js'

  const STEPS = ['Title & Framework', 'Description', 'Diagram', 'Code Source', 'Dependencies', 'Assumptions', 'Iterations', 'AI Components', 'Review & Run']
  const LAST_STEP = STEPS.length - 1
  // Keep in sync with MAX_DESCRIPTION_CHARS in backend/models/api.py (BB-126).
  const MAX_DESCRIPTION_CHARS = 50_000

  let step = 0
  let submitting = false

  let title = ''
  let framework = 'STRIDE'
  let description = ''
  /** @typedef {{ file: File, name: string, kind: 'png'|'jpeg'|'mermaid', size: number, preview: string|null, parseError?: string|null }} DiagramFileEntry */
  /** @type {DiagramFileEntry[]} */
  let diagramFiles = []
  let diagramInputKey = 0
  let assumptions = []
  let newAssumption = ''
  let iterationCount = 3
  let hasAiComponents = false
  let strictMode = false
  let scoringMethod = 'dread'

  let llmAnalysisLoading = false
  let llmDescriptionGaps = []
  let llmAssumptionsGaps = []
  let llmContradictions = []
  let llmSkipped = null
  let _analyzeDebounceTimer = null
  let _analyzeController = null

  function _clearLlmResults() {
    llmDescriptionGaps = []
    llmAssumptionsGaps = []
    llmContradictions = []
    llmSkipped = null
    llmAnalysisLoading = false
  }

  function scheduleAnalysis() {
    clearTimeout(_analyzeDebounceTimer)
    if (_analyzeController) _analyzeController.abort()
    _analyzeController = null
    if (description.trim().length < 200) { _clearLlmResults(); return }
    _analyzeDebounceTimer = setTimeout(runAnalysis, 600)
  }

  async function runAnalysis() {
    _analyzeController = new AbortController()
    const signal = _analyzeController.signal
    llmAnalysisLoading = true
    try {
      const result = await analyzeBundle({ description: description.trim(), assumptions, mermaidDiagrams: mermaidTexts, framework, hasAi: hasAiComponents, signal })
      llmDescriptionGaps = result.description.gaps
      llmAssumptionsGaps = result.assumptions.gaps
      llmContradictions = result.contradictions ?? []
      llmSkipped = result.llm_skipped ?? null
    } catch (err) {
      if (err.name !== 'AbortError') console.warn('Pre-flight analysis failed:', err.message)
    } finally {
      llmAnalysisLoading = false
    }
  }

  // Mermaid sources go to the contradiction check. A string key, so renaming a
  // diagram (a new array, same texts) doesn't start another analysis.
  $: mermaidTexts = diagramFiles.filter(d => d.kind === 'mermaid' && typeof d.text === 'string').map(d => d.text)
  $: mermaidKey = mermaidTexts.join('\u0000')

  $: { description; assumptions; mermaidKey; scheduleAnalysis() }

  $: strictBlocked = strictMode && (
    llmDescriptionGaps.some(g => g.severity === 'error') ||
    llmAssumptionsGaps.some(g => g.severity === 'error') ||
    llmContradictions.some(c => c.severity === 'error')
  )

  $: providerKeyMissing = (() => {
    if (!$config) return false
    const p = $config.default_provider
    if (p === 'anthropic') return $config.anthropic_api_key_set === false
    if (p === 'openai') return $config.openai_api_key_set === false
    return false
  })()
  $: providerLabel = $config?.default_provider ?? 'the provider'
  $: depsAnalysisEnabled = $config?.deps_analysis_enabled !== false

  let selectedCodeSourceId = null
  let readySources = []
  let loadingSources = false
  let sourcesLoaded = false
  let sourcesProjectId = $currentProject?.id

  // Sources belong to a project and a run refuses another project's source, so a
  // sidebar project switch mid-wizard drops the list and the selection.
  $: if ($currentProject?.id !== sourcesProjectId) {
    sourcesProjectId = $currentProject?.id
    sourcesLoaded = false
    readySources = []
    selectedCodeSourceId = null
  }

  // Architecture diagrams — multi-file upload. Keep in sync with backend/image/validation.py.
  const MAX_DIAGRAMS = 5
  const MAX_IMAGE_SIZE_BYTES = 3_932_160 // 3.75 MB
  const MAX_MERMAID_SIZE_BYTES = 100 * 1024 // 100 KB
  const MAX_TOTAL_IMAGE_BYTES = 15 * 1024 * 1024 // 15 MB
  const MAX_TOTAL_MERMAID_BYTES = 200 * 1024 // 200 KB
  const DIAGRAM_EXT_KIND = { '.png': 'png', '.jpg': 'jpeg', '.jpeg': 'jpeg', '.mmd': 'mermaid', '.txt': 'mermaid' }

  // Dependency capability engine — package.json (+ optional lockfile) input.
  const MAX_MANIFEST_BYTES = 1024 * 1024
  const MAX_LOCKFILE_BYTES = 20 * 1024 * 1024
  let manifestFile = null
  let lockfileFile = null
  let depsSourceMode = 'npm'
  let useCodeSourceManifest = false

  function handleManifestChange(e) {
    const file = e.target.files[0]
    // Any manifest change (including clearing the input) invalidates a
    // previously chosen lockfile — its own input is only rendered while a
    // manifest is set, so a stale File object left in this variable would
    // otherwise get silently re-uploaded once a new manifest is chosen.
    lockfileFile = null
    if (!file) { manifestFile = null; return }
    if (file.size > MAX_MANIFEST_BYTES) {
      notify('error', 'package.json must be under 1 MB')
      e.target.value = ''
      manifestFile = null
      return
    }
    manifestFile = file
    missingFiles = { ...missingFiles, manifest: null, lockfile: null }
  }

  function handleLockfileChange(e) {
    const file = e.target.files[0]
    if (!file) { lockfileFile = null; return }
    if (file.size > MAX_LOCKFILE_BYTES) {
      notify('error', 'Lockfile must be under 20 MB')
      e.target.value = ''
      return
    }
    lockfileFile = file
  }

  $: if (step === 3 && !sourcesLoaded) loadSources()

  let sourcesSeq = 0

  async function loadSources() {
    const seq = ++sourcesSeq
    loadingSources = true
    sourcesLoaded = true
    try {
      const all = await listCodeSources({ project_id: $currentProject?.id })
      // A project switch (or Retry) started a newer request; drop this stale list.
      if (seq !== sourcesSeq) return
      readySources = all.filter(s => s.last_index_status === 'ready')
    } catch (err) {
      if (seq !== sourcesSeq) return
      console.warn('NewModel: failed to load code sources', err)
    } finally {
      if (seq === sourcesSeq) loadingSources = false
    }
  }

  const AUTH_RE = /\b(auth(?:entication|orization)?|oauth|jwt|token|saml|sso|password|credential|api.?key|bearer|session|login|mfa|2fa)\b/i
  const BOUNDARY_RE = /\b(trust.?boundary|network.?segment|dmz|firewall|vlan|subnet|vpc|perimeter|internet.?facing|internal|external|public|private)\b/i
  const FLOW_RE = /\b(sends?|receives?|transfers?|communicates?|calls?|requests?|responses?|reads?|writes?|stores?|fetches?|connects?|publishes?|subscribes?)\b/i
  const EXTERNAL_RE = /\b(third.?party|external|vendor|api|webhook|integration|partner|upstream|downstream|database|db|queue|broker|cache|cdn|dns|smtp|email)\b/i

  $: descriptionGaps = (() => {
    const d = description.trim()
    if (d.length < 80) return []
    const gaps = []
    if (!AUTH_RE.test(d)) gaps.push({ field: 'authentication', message: 'No auth mechanism mentioned (OAuth, JWT, API key, etc.)' })
    if (!BOUNDARY_RE.test(d)) gaps.push({ field: 'trust boundaries', message: 'No trust boundaries described (internet-facing, internal, VPC, etc.)' })
    if (!FLOW_RE.test(d)) gaps.push({ field: 'data flows', message: 'No data flows mentioned (sends, receives, stores, etc.)' })
    if (!EXTERNAL_RE.test(d)) gaps.push({ field: 'external systems', message: 'No external systems named (DB, queue, 3rd-party API, etc.)' })
    return gaps
  })()

  $: nextDisabled = (() => {
    if (step === 0) return !title.trim() || title.length > 200
    if (step === 1) return description.trim().length < 10 || description.length > MAX_DESCRIPTION_CHARS
    // A signed-in user without a project can't create a model: the server would
    // refuse it (403) because the target project would be the Default Project.
    if (step === 8) return submitting || strictBlocked || providerKeyMissing || ($currentUser && !$currentProject)
    return false
  })()

  function diagramKindFor(filename) {
    const ext = '.' + filename.split('.').pop().toLowerCase()
    return DIAGRAM_EXT_KIND[ext] ?? null
  }

  function stemOf(filename) {
    const base = filename.replace(/\.[^./]+$/, '')
    return base || filename
  }

  // Validates every newly picked file into a local `accepted` list before ever
  // touching `diagramFiles`, so a rejected file can never affect already-accepted ones.
  function handleDiagramFilesChange(e) {
    const picked = Array.from(e.target.files ?? [])
    if (picked.length === 0) return
    const accepted = []
    for (const file of picked) {
      const kind = diagramKindFor(file.name)
      if (!kind) {
        notify('error', `${file.name}: unsupported format (use .png, .jpg, .jpeg, .mmd, or .txt)`)
        continue
      }
      const isImage = kind !== 'mermaid'
      const maxSize = isImage ? MAX_IMAGE_SIZE_BYTES : MAX_MERMAID_SIZE_BYTES
      if (file.size > maxSize) {
        const limitLabel = isImage ? `${(MAX_IMAGE_SIZE_BYTES / 1024 / 1024).toFixed(2)} MB` : `${MAX_MERMAID_SIZE_BYTES / 1024} KB`
        notify('error', `${file.name}: too large (max ${limitLabel})`)
        continue
      }
      if (diagramFiles.length + accepted.length >= MAX_DIAGRAMS) {
        notify('error', `${file.name}: skipped — maximum ${MAX_DIAGRAMS} diagrams per model`)
        continue
      }
      const existingImageBytes = diagramFiles.filter(d => d.kind !== 'mermaid').reduce((s, d) => s + d.size, 0)
      const acceptedImageBytes = accepted.filter(d => d.kind !== 'mermaid').reduce((s, d) => s + d.size, 0)
      const prospectiveImageBytes = existingImageBytes + acceptedImageBytes + (isImage ? file.size : 0)
      if (isImage && prospectiveImageBytes > MAX_TOTAL_IMAGE_BYTES) {
        notify('error', `${file.name}: skipped — total image size would exceed ${MAX_TOTAL_IMAGE_BYTES / 1024 / 1024} MB`)
        continue
      }
      const existingMermaidBytes = diagramFiles.filter(d => d.kind === 'mermaid').reduce((s, d) => s + d.size, 0)
      const acceptedMermaidBytes = accepted.filter(d => d.kind === 'mermaid').reduce((s, d) => s + d.size, 0)
      const prospectiveMermaidBytes = existingMermaidBytes + acceptedMermaidBytes + (!isImage ? file.size : 0)
      if (!isImage && prospectiveMermaidBytes > MAX_TOTAL_MERMAID_BYTES) {
        notify('error', `${file.name}: skipped — total Mermaid size would exceed ${MAX_TOTAL_MERMAID_BYTES / 1024} KB`)
        continue
      }
      accepted.push({ file, name: stemOf(file.name), kind, size: file.size, preview: null })
    }
    // Bumped on both the accept and reject paths so the native file list
    // clears and the same filename can be re-picked immediately.
    diagramInputKey++
    if (accepted.length === 0) return
    // Attaching anything means the diagrams from before a reload were dealt with.
    missingFiles = { ...missingFiles, diagrams: [] }
    for (const entry of accepted) {
      if (entry.kind === 'mermaid') {
        checkMermaidFile(entry.file)
      } else {
        const reader = new FileReader()
        reader.onload = (ev) => {
          // Look up by File identity, not the captured `entry` object — a
          // rename before this resolves would otherwise write the preview
          // onto a now-discarded copy and the thumbnail would never appear.
          diagramFiles = diagramFiles.map(d => d.file === entry.file ? { ...d, preview: ev.target.result } : d)
        }
        reader.readAsDataURL(entry.file)
      }
    }
    diagramFiles = [...diagramFiles, ...accepted]
  }

  // Flags a file Mermaid can't parse right in its row (BB-125). Informational: the
  // file is still sent, and the server rejects what is plainly not a diagram.
  // The text is kept on the row for the pre-flight contradiction check.
  async function checkMermaidFile(file) {
    let text
    try {
      text = await file.text()
    } catch {
      return
    }
    let parseError = null
    let checked = true
    try {
      parseError = await checkMermaidSource(text)
    } catch {
      checked = false
    }
    // Look up by File identity: the row may have been renamed or removed meanwhile.
    diagramFiles = diagramFiles.map(d => d.file === file ? { ...d, text, ...(checked ? { parseError } : {}) } : d)
  }

  function removeDiagramFile(index) {
    diagramFiles = diagramFiles.filter((_, i) => i !== index)
  }

  function renameDiagramFile(index, newName) {
    diagramFiles = diagramFiles.map((d, i) => i === index ? { ...d, name: newName } : d)
  }

  function addAssumption() {
    const val = newAssumption.trim()
    if (val) { assumptions = [...assumptions, val]; newAssumption = '' }
  }

  // ── Draft, history and leaving (BB-124) ────────────────────────────────────
  // Text and choices survive a refresh or a trip out of the wizard (per tab);
  // files can't be stored, so their names are kept to ask for them again.

  /** Names of files attached before a reload, to ask for them again. */
  let missingFiles = { diagrams: [], manifest: null, lockfile: null }
  let restored = false
  let mounted = false
  // Set once the run is accepted: nothing left to save or warn about.
  let finished = false

  /** The furthest step the current input allows (Next is disabled past it). */
  function reachableStep() {
    if (!title.trim() || title.length > 200) return 0
    if (description.trim().length < 10 || description.length > MAX_DESCRIPTION_CHARS) return 1
    return LAST_STEP
  }

  function stepFromQuery(qs) {
    const n = Number.parseInt(new URLSearchParams(qs ?? '').get('step') ?? '', 10)
    return Number.isNaN(n) ? null : n
  }

  /** Move to `n` and record it in the URL, so the browser's Back returns here.
   * Next is disabled past what the input allows, so only the URL needs the clamp. */
  function goToStep(n) {
    step = Math.max(0, Math.min(n, LAST_STEP))
    push(`/models/new?step=${step}`)
  }

  // The browser's Back/Forward changes ?step=; a hand-typed step past what the
  // input allows lands on the furthest allowed one.
  $: if (mounted) followQuery($querystring)

  function followQuery(qs) {
    const wanted = stepFromQuery(qs)
    if (wanted === null) return
    const allowed = Math.max(0, Math.min(wanted, reachableStep()))
    if (allowed !== step) step = allowed
  }

  function applyDraft(d) {
    if (typeof d.title === 'string') title = d.title
    if (['STRIDE', 'MAESTRO', 'HYBRID'].includes(d.framework)) framework = d.framework
    if (typeof d.description === 'string') description = d.description
    if (Array.isArray(d.assumptions)) assumptions = d.assumptions.filter(a => typeof a === 'string')
    if (typeof d.newAssumption === 'string') newAssumption = d.newAssumption
    if (Number.isInteger(d.iterationCount) && d.iterationCount >= 1 && d.iterationCount <= 15) iterationCount = d.iterationCount
    if (typeof d.hasAiComponents === 'boolean') hasAiComponents = d.hasAiComponents
    if (typeof d.strictMode === 'boolean') strictMode = d.strictMode
    if (['dread', 'cvss', 'both'].includes(d.scoringMethod)) scoringMethod = d.scoringMethod
    if (['npm', 'both'].includes(d.depsSourceMode)) depsSourceMode = d.depsSourceMode
    if (typeof d.useCodeSourceManifest === 'boolean') useCodeSourceManifest = d.useCodeSourceManifest
    // A source belongs to a project: only keep the choice in the same one.
    if (typeof d.selectedCodeSourceId === 'string' && d.projectId === ($currentProject?.id ?? null)) {
      selectedCodeSourceId = d.selectedCodeSourceId
    }
    const files = d.files ?? {}
    missingFiles = {
      diagrams: Array.isArray(files.diagrams) ? files.diagrams.filter(n => typeof n === 'string') : [],
      manifest: typeof files.manifest === 'string' ? files.manifest : null,
      lockfile: typeof files.lockfile === 'string' ? files.lockfile : null,
    }
  }

  function resetForm() {
    title = ''; framework = 'STRIDE'; description = ''
    assumptions = []; newAssumption = ''
    iterationCount = 3; hasAiComponents = false; strictMode = false; scoringMethod = 'dread'
    diagramFiles = []; diagramInputKey++
    manifestFile = null; lockfileFile = null; depsSourceMode = 'npm'; useCodeSourceManifest = false
    selectedCodeSourceId = null
    missingFiles = { diagrams: [], manifest: null, lockfile: null }
  }

  function discardDraft() {
    clearDraft()
    resetForm()
    restored = false
    goToStep(0)
  }

  $: dirty = !!(
    title.trim() || description.trim() || assumptions.length || newAssumption.trim() ||
    diagramFiles.length || manifestFile || lockfileFile
  )

  // Saved on every change; cheap, and a reload can come at any moment.
  $: if (mounted && !finished) {
    if (dirty) {
      saveDraft({
        title, framework, description, assumptions, newAssumption, iterationCount,
        hasAiComponents, strictMode, scoringMethod, depsSourceMode, useCodeSourceManifest,
        selectedCodeSourceId, projectId: $currentProject?.id ?? null, step,
        files: {
          // Attached now, or still missing from before a reload.
          diagrams: diagramFiles.length ? diagramFiles.map(d => d.name) : missingFiles.diagrams,
          manifest: manifestFile?.name ?? missingFiles.manifest,
          lockfile: lockfileFile?.name ?? missingFiles.lockfile,
        },
      })
    } else {
      clearDraft()
    }
  }

  function warnBeforeUnload(event) {
    if (!dirty || finished) return
    event.preventDefault()
    event.returnValue = '' // Chrome needs it set; the browser writes its own text.
  }

  onMount(() => {
    const draft = loadDraft()
    if (draft) {
      applyDraft(draft)
      restored = true
    }
    const fromUrl = stepFromQuery($querystring)
    const wanted = fromUrl ?? (draft && Number.isInteger(draft.step) ? draft.step : 0)
    step = Math.max(0, Math.min(wanted, reachableStep()))
    mounted = true
    window.addEventListener('beforeunload', warnBeforeUnload)
    return () => window.removeEventListener('beforeunload', warnBeforeUnload)
  })

  function removeAssumption(i) {
    assumptions = assumptions.filter((_, idx) => idx !== i)
  }

  async function handleSubmit() {
    // Text typed but never "Add"ed is still meant (BB-123); addAssumption ignores blank.
    addAssumption()
    submitting = true
    try {
      const model = await createModel({
        title: title.trim(),
        description: description.trim(),
        framework,
        iteration_count: iterationCount,
        project_id: $currentProject?.id,
        scoring_method: scoringMethod,
      })
      const fd = new FormData()
      fd.append('assumptions', JSON.stringify(assumptions))
      fd.append('has_ai_components', String(hasAiComponents))
      if (diagramFiles.length > 0) {
        for (const entry of diagramFiles) fd.append('diagrams', entry.file)
        fd.append('diagram_names', JSON.stringify(diagramFiles.map(d => d.name)))
      }
      if (selectedCodeSourceId) fd.append('code_source_id', selectedCodeSourceId)
      if (manifestFile) {
        fd.append('dependency_manifest', manifestFile)
        if (lockfileFile) fd.append('dependency_lockfile', lockfileFile)
        fd.append('deps_source_mode', depsSourceMode)
      } else if (selectedCodeSourceId && useCodeSourceManifest) {
        fd.append('use_code_source_manifest', 'true')
        fd.append('deps_source_mode', depsSourceMode)
      }
      // The server deletes the model again if it rejects this first run (BB-122).
      fd.append('discard_model_on_reject', 'true')
      pipelineEvents.set([])
      pipelineRunning.set(true)
      const modelId = model.id
      // Leave the wizard only once the run is accepted: a rejected upload used to
      // arrive after navigating away, losing everything typed (BB-122).
      let accepted = false
      const rejection = await new Promise(resolve => {
        const abort = subscribeToRun(
          modelId, fd,
          evt => {
            pipelineEvents.update(es => [...es, evt])
            if (evt.step === 'complete' && evt.data?.threats?.threats) threats.set(evt.data.threats.threats)
          },
          err => {
            pipelineRunning.set(false)
            if (accepted) notify('error', `Pipeline error: ${err.message}`)
            else resolve(err)
          },
          async () => {
            pipelineRunning.set(false)
            // Aborted before the server answered: no error, no open.
            if (!accepted) { resolve(new Error('the request was cancelled')); return }
            try { const refreshed = await getModel(modelId); currentModel.set(refreshed); threats.set(refreshed.threats ?? []) } catch { /* ignore */ }
          },
          () => { accepted = true; resolve(null) },
        )
        abortRun.set(abort)
      })
      if (rejection) {
        // The draft stays: everything typed is still on the page and in storage.
        notify('error', `Run not started: ${rejection.message}`)
        submitting = false
        return
      }
      finished = true
      clearDraft()
      await push(`/models/${model.id}`)
    } catch (err) {
      notify('error', `Failed to create model: ${err.message}`)
      pipelineRunning.set(false)
      submitting = false
    }
  }

  const LABEL_CLASS = 'block text-xs font-medium text-c-muted mb-1 uppercase tracking-wide'
  const INPUT_CLASS = 'field w-full'
</script>

<div class="max-w-[880px] mx-auto">
  <h1 class="text-xl font-semibold text-c-text mb-4">New Threat Model</h1>
  {#if restored}
    <div role="status" class="card mb-4 px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-c-blue/30 bg-c-blue/5">
      <p class="text-sm text-c-text2">Restored your unsaved draft from this tab.</p>
      <button type="button" on:click={discardDraft} class="btn-ghost text-xs px-3 py-1">Discard draft</button>
    </div>
  {/if}
  <Wizard
    steps={STEPS}
    currentStep={step}
    {nextDisabled}
    {submitting}
    onnext={() => { addAssumption(); goToStep(step + 1) }}
    onback={() => goToStep(step - 1)}
    onsubmit={handleSubmit}
  >
    {#if step === 0}
      <div class="space-y-5">
        <div>
          <label class="{LABEL_CLASS}" for="title">Model title</label>
          <input id="title" type="text" bind:value={title} maxlength="200"
            placeholder="e.g. Payment Gateway, Auth Service"
            class="{INPUT_CLASS}" />
          <p class="mt-1 font-mono text-[11px] text-c-faint">{title.length}/200</p>
        </div>
        <fieldset>
          <legend class="{LABEL_CLASS}">Threat framework</legend>
          <div class="flex gap-4 mt-2">
            {#each ['STRIDE', 'MAESTRO', 'HYBRID'] as fw}
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="radio" name="framework" bind:group={framework} value={fw}
                  class="text-c-accent focus:ring-c-accent" />
                <span class="text-sm font-medium text-c-text2">{fw}</span>
              </label>
            {/each}
          </div>
          <p class="mt-2 text-xs text-c-muted">
            {#if framework === 'STRIDE'}
              Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege.
            {:else if framework === 'MAESTRO'}
              AI/ML-specific: Model Security, Data Security, LLM Security, Pipeline Security, and more.
            {:else}
              Both STRIDE and MAESTRO — full coverage for systems with AI/ML components.
            {/if}
          </p>
        </fieldset>
      </div>

    {:else if step === 1}
      <div class="space-y-3">
        <div>
          <label class="{LABEL_CLASS}" for="description">System description</label>
          <textarea id="description" bind:value={description} rows="6" maxlength={MAX_DESCRIPTION_CHARS}
            aria-describedby="description-count"
            placeholder="Describe your system architecture, components, data flows, and trust boundaries. The more detail you provide, the more targeted the threat model will be."
            class="{INPUT_CLASS} resize-none"></textarea>
          <p id="description-count" class="mt-1 font-mono text-[11px] {description.trim().length < 10 || description.length > MAX_DESCRIPTION_CHARS ? 'text-c-critical' : 'text-c-faint'}">
            {description.length.toLocaleString('en-US')} / {MAX_DESCRIPTION_CHARS.toLocaleString('en-US')} chars (min 10)
          </p>
        </div>

        {#if description.trim().length >= 80}
          <div class="rounded-panel border px-3 py-2.5 space-y-1.5
            {descriptionGaps.length === 0 ? 'border-c-green/30 bg-c-green/5' : 'border-c-high/30 bg-c-high/5'}">
            {#if descriptionGaps.length === 0}
              <p class="text-xs font-medium text-c-green flex items-center gap-1.5">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
                Description looks complete
              </p>
            {:else}
              <p class="text-xs font-medium text-c-high">Coverage gaps detected — consider adding:</p>
              <ul class="space-y-1">
                {#each descriptionGaps as gap}
                  <li class="text-xs text-c-muted flex items-start gap-1.5">
                    <svg class="w-3 h-3 mt-0.5 flex-shrink-0 text-c-high" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>
                    <span><span class="font-medium text-c-text2">{gap.field}:</span> {gap.message}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </div>
        {/if}

        {#if description.trim().length >= 200}
          <PreFlightPanel title="Description coverage (AI)" loading={llmAnalysisLoading} gaps={llmDescriptionGaps} collapsed={true} {llmSkipped} />
        {/if}
      </div>

    {:else if step === 2}
      <div class="space-y-4">
        {#if missingFiles.diagrams.length > 0 && diagramFiles.length === 0}
          <p role="status" class="rounded-panel border border-c-high/30 bg-c-high/5 px-3 py-2 text-xs text-c-text2">
            Re-attach your diagrams: files can't be kept across a reload. Before it you had
            <span class="font-medium">{missingFiles.diagrams.join(', ')}</span>.
          </p>
        {/if}
        <div>
          <label class="{LABEL_CLASS}" for="file-diagram">Architecture diagrams <span class="text-c-faint font-normal normal-case">(optional, up to {MAX_DIAGRAMS})</span></label>
          {#key diagramInputKey}
          <input id="file-diagram" type="file" multiple accept=".png,.jpg,.jpeg,.mmd,.txt"
            on:change={handleDiagramFilesChange}
            disabled={diagramFiles.length >= MAX_DIAGRAMS}
            class="block w-full text-sm text-c-muted file:mr-3 file:py-1.5 file:px-3 file:rounded-panel file:border file:border-c-border file:text-xs file:font-medium file:bg-c-well file:text-c-text2 hover:file:bg-c-panel disabled:opacity-50" />
          {/key}
          <p class="mt-1 text-xs text-c-faint">
            PNG/JPG up to {(MAX_IMAGE_SIZE_BYTES / 1024 / 1024).toFixed(2)} MB each ({MAX_TOTAL_IMAGE_BYTES / 1024 / 1024} MB total),
            Mermaid .mmd/.txt up to {MAX_MERMAID_SIZE_BYTES / 1024} KB each ({MAX_TOTAL_MERMAID_BYTES / 1024} KB total). Max {MAX_DIAGRAMS} diagrams.
            Images are read by vision models. Some providers/models (Ollama, and text-only Bedrock models) don't send images; Mermaid diagrams are still used.
          </p>
        </div>

        {#if diagramFiles.length > 0}
          <ul class="space-y-2">
            {#each diagramFiles as entry, i (entry.file)}
              <li class="flex flex-wrap items-center gap-3 bg-c-well border border-c-border rounded-panel px-3 py-2">
                {#if entry.kind !== 'mermaid' && entry.preview}
                  <img src={entry.preview} alt="" class="w-10 h-10 rounded object-cover flex-shrink-0 border border-c-border" />
                {:else}
                  <svg class="w-5 h-5 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8"><path stroke-linecap="round" stroke-linejoin="round" d="M6 2.5h5.5L14 5v10.5a1 1 0 01-1 1H6a1 1 0 01-1-1V3.5a1 1 0 011-1z"/><path stroke-linecap="round" stroke-linejoin="round" d="M11.5 2.5V5H14"/></svg>
                {/if}
                <input type="text" value={entry.name} on:change={(e) => renameDiagramFile(i, e.target.value)}
                  aria-label="Diagram name: {entry.name}"
                  class="flex-1 field text-sm py-1" />
                <span class="font-mono text-[11px] px-2 py-0.5 rounded-chip border flex-shrink-0 {entry.kind === 'mermaid' ? 'chip-violet' : 'chip-blue'}">
                  {entry.kind === 'mermaid' ? 'mermaid' : entry.kind}
                </span>
                <span class="font-mono text-[11px] text-c-faint flex-shrink-0 w-16 text-right">
                  {entry.size < 1024 ? `${entry.size} B` : `${(entry.size / 1024).toFixed(0)} KB`}
                </span>
                <button type="button" on:click={() => removeDiagramFile(i)}
                  aria-label="Remove diagram: {entry.name}"
                  class="text-c-faint hover:text-c-critical flex-shrink-0 transition-colors">
                  <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8"><path stroke-linecap="round" d="M5 5l10 10M15 5L5 15"/></svg>
                </button>
                {#if entry.parseError}
                  <p class="basis-full text-xs text-c-high" role="alert">
                    Mermaid can't parse this file: {entry.parseError}
                  </p>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </div>

    {:else if step === 3}
      <div class="space-y-4">
        <div class="flex items-center justify-between">
          <p class="text-sm font-medium text-c-text2">Code context <span class="text-c-faint font-normal">(optional)</span></p>
          <div class="flex items-center gap-3">
            <button type="button" on:click={() => { sourcesLoaded = false }}
              class="text-xs text-c-muted hover:text-c-text" title="Refresh source list">Refresh</button>
            <a href="/sources" use:link class="text-xs text-c-accent hover:underline">Manage sources</a>
          </div>
        </div>
        <p class="text-xs text-c-muted">Select an indexed code repository to give the pipeline additional context.</p>

        {#if loadingSources}
          <p class="text-sm text-c-faint py-4 text-center">Loading sources…</p>
        {:else if readySources.length === 0}
          <div class="rounded-panel border border-c-border bg-c-well px-4 py-6 text-center space-y-1">
            <p class="text-sm text-c-muted">No indexed sources available.</p>
            <a href="/sources" use:link class="text-xs text-c-accent hover:underline">Add a repository on the Sources page →</a>
          </div>
        {:else}
          <div class="space-y-2">
            <label class="flex items-center gap-3 p-3 rounded-panel border cursor-pointer transition-colors
              {selectedCodeSourceId === null ? 'border-c-accent/40 bg-c-accent/5' : 'border-c-border hover:bg-c-well'}">
              <input type="radio" name="code-source" bind:group={selectedCodeSourceId} value={null} class="text-c-accent" />
              <div>
                <p class="text-sm font-medium text-c-text2">None</p>
                <p class="text-xs text-c-faint">No code context</p>
              </div>
            </label>
            {#each readySources as src (src.id)}
              <label class="flex items-center gap-3 p-3 rounded-panel border cursor-pointer transition-colors
                {selectedCodeSourceId === src.id ? 'border-c-accent/40 bg-c-accent/5' : 'border-c-border hover:bg-c-well'}">
                <input type="radio" name="code-source" bind:group={selectedCodeSourceId} value={src.id} class="text-c-accent" />
                <div class="min-w-0">
                  <p class="text-sm font-medium text-c-text2">{src.name}</p>
                  <p class="font-mono text-xs text-c-faint truncate">{src.git_url}{src.ref ? ` @ ${src.ref}` : ''}</p>
                </div>
              </label>
            {/each}
          </div>
        {/if}
      </div>

    {:else if step === 4}
      <div class="space-y-4">
        <p class="text-sm font-medium text-c-text2">Dependencies <span class="text-c-faint font-normal">(optional)</span></p>
        {#if !depsAnalysisEnabled}
          <div class="rounded-panel border border-c-border bg-c-well px-4 py-6 text-center space-y-1">
            <p class="text-sm text-c-muted">Dependency analysis is disabled on this instance.</p>
            <p class="text-xs text-c-faint">An admin can enable it with DEPS_ANALYSIS_ENABLED.</p>
          </div>
        {:else}
        <p class="text-xs text-c-muted">Upload a package.json (and optional lockfile) to fold the dependency capability engine's findings into this model — what each package can do, and drift between the npm tarball and its GitHub source.</p>
        {#if missingFiles.manifest && !manifestFile}
          <p role="status" class="rounded-panel border border-c-high/30 bg-c-high/5 px-3 py-2 text-xs text-c-text2">
            Re-attach your package.json: files can't be kept across a reload. Before it you had
            <span class="font-medium">{missingFiles.manifest}{missingFiles.lockfile ? ` and ${missingFiles.lockfile}` : ''}</span>.
          </p>
        {/if}

        <div>
          <label class="{LABEL_CLASS}" for="file-manifest">package.json</label>
          <input id="file-manifest" type="file" accept="application/json,.json"
            on:change={handleManifestChange}
            class="block w-full text-sm text-c-muted file:mr-3 file:py-1.5 file:px-3 file:rounded-panel file:border file:border-c-border file:text-xs file:font-medium file:bg-c-well file:text-c-text2 hover:file:bg-c-panel" />
          <p class="mt-1 text-xs text-c-faint">JSON, max 1 MB, up to 50 resolvable direct dependencies.</p>
        </div>

        {#if manifestFile}
          <div class="flex items-center gap-2 text-sm text-c-muted bg-c-well border border-c-border rounded-panel px-3 py-2">
            <svg class="w-4 h-4 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M4 4a2 2 0 012-2h4.586A2 2 0 0112 2.586L15.414 6A2 2 0 0116 7.414V16a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" clip-rule="evenodd"/></svg>
            {manifestFile.name}
          </div>

          {#key manifestFile}
          <div>
            <label class="{LABEL_CLASS}" for="file-lockfile">package-lock.json <span class="text-c-faint font-normal normal-case">(optional)</span></label>
            <input id="file-lockfile" type="file" accept="application/json,.json"
              on:change={handleLockfileChange}
              class="block w-full text-sm text-c-muted file:mr-3 file:py-1.5 file:px-3 file:rounded-panel file:border file:border-c-border file:text-xs file:font-medium file:bg-c-well file:text-c-text2 hover:file:bg-c-panel" />
            <p class="mt-1 text-xs text-c-faint">Max 20 MB. Pins exact resolved versions.</p>
          </div>
          {/key}
          {#if lockfileFile}
            <div class="flex items-center gap-2 text-sm text-c-muted bg-c-well border border-c-border rounded-panel px-3 py-2">
              <svg class="w-4 h-4 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M4 4a2 2 0 012-2h4.586A2 2 0 0112 2.586L15.414 6A2 2 0 0116 7.414V16a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" clip-rule="evenodd"/></svg>
              {lockfileFile.name}
            </div>
          {/if}
        {:else if selectedCodeSourceId}
          <label class="flex items-start gap-3 cursor-pointer">
            <input type="checkbox" bind:checked={useCodeSourceManifest}
              class="mt-0.5 h-4 w-4 rounded border-c-border text-c-accent focus:ring-c-accent" />
            <div>
              <p class="text-sm font-medium text-c-text2">Use the code source's own package.json</p>
              <p class="text-xs text-c-muted mt-0.5">Auto-detects the root manifest (and lockfile) from the selected code source's clone. Nothing new is fetched from the repo.</p>
            </div>
          </label>
        {/if}

        {#if manifestFile || (selectedCodeSourceId && useCodeSourceManifest)}
          <fieldset>
            <legend class="{LABEL_CLASS}">Analysis depth</legend>
            <div class="flex gap-4 mt-1">
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="radio" name="deps-source" bind:group={depsSourceMode} value="npm" class="text-c-accent focus:ring-c-accent" />
                <span class="text-sm font-medium text-c-text2">Fast (npm)</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="radio" name="deps-source" bind:group={depsSourceMode} value="both" class="text-c-accent focus:ring-c-accent" />
                <span class="text-sm font-medium text-c-text2">Deep (npm + GitHub drift)</span>
              </label>
            </div>
          </fieldset>
        {/if}
        {/if}
      </div>

    {:else if step === 5}
      <div class="space-y-3">
        <p class="text-sm font-medium text-c-text2">Assumptions <span class="text-c-faint font-normal">(optional)</span></p>
        <p class="text-xs text-c-muted">List existing security controls, scope boundaries, and focus areas.</p>
        <div class="flex gap-2">
          <input type="text" bind:value={newAssumption}
            aria-label="New assumption"
            placeholder="e.g. TLS 1.3 enforced on all client connections"
            on:keydown={e => e.key === 'Enter' && addAssumption()}
            class="flex-1 field" />
          <button type="button" on:click={addAssumption} class="btn-ghost text-xs px-3">Add</button>
        </div>
        {#if assumptions.length > 0}
          <ul class="space-y-1">
            {#each assumptions as a, i}
              <li class="flex items-center justify-between bg-c-well border border-c-border rounded-panel px-3 py-1.5 text-sm text-c-text2">
                {a}
                <button type="button" on:click={() => removeAssumption(i)}
                  aria-label="Remove assumption: {a}"
                  class="text-c-faint hover:text-c-critical ml-2 transition-colors">
                  <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clip-rule="evenodd"/></svg>
                </button>
              </li>
            {/each}
          </ul>
        {/if}

        {#if description.trim().length >= 200}
          <PreFlightPanel title="Assumptions coverage (AI)" loading={llmAnalysisLoading} gaps={llmAssumptionsGaps} />
          <PreFlightPanel title="Consistency" loading={llmAnalysisLoading} gaps={[]} contradictions={llmContradictions} {llmSkipped} />
        {/if}
      </div>

    {:else if step === 6}
      <div class="space-y-4">
        <div>
          <label class="{LABEL_CLASS}" for="iterations">
            Iteration count: <span class="text-c-accent font-semibold font-mono">{iterationCount}</span>
          </label>
          <input id="iterations" type="range" min="1" max="15" bind:value={iterationCount}
            class="w-full accent-c-accent mt-2" />
          <div class="flex justify-between font-mono text-[11px] text-c-faint mt-1">
            <span>1 — Quick</span>
            <span>15 — Thorough</span>
          </div>
        </div>
        <p class="text-xs text-c-muted">Each iteration runs gap analysis and generates additional threats. More iterations = broader coverage, longer runtime.</p>
      </div>

    {:else if step === 7}
      <div class="space-y-4">
        {#if framework === 'MAESTRO' || framework === 'HYBRID'}
          <div class="rounded-panel border border-c-accent/30 bg-c-accent/5 px-4 py-3 text-sm text-c-accent">
            {#if framework === 'MAESTRO'}
              MAESTRO framework already generates AI/ML-specific threats exclusively.
            {:else}
              HYBRID framework generates threats with both STRIDE and MAESTRO categories in a single pass.
            {/if}
          </div>
        {:else}
          <label class="flex items-start gap-3 cursor-pointer">
            <input type="checkbox" bind:checked={hasAiComponents}
              class="mt-0.5 h-4 w-4 rounded border-c-border text-c-accent focus:ring-c-accent" />
            <div>
              <p class="text-sm font-medium text-c-text2">System includes AI/ML components</p>
              <p class="text-xs text-c-muted mt-0.5">Enables MAESTRO threat generation alongside STRIDE: model inversion, prompt injection, data poisoning, and other AI-specific risks.</p>
            </div>
          </label>
        {/if}

        <div class="pt-2 border-t border-c-border space-y-2">
          <p class="text-sm font-medium text-c-text2">Severity scoring</p>
          <p class="text-xs text-c-muted">DREAD stays the default. CVSS v3.1 adds an industry-standard score exports (SARIF/GitHub code scanning) can consume directly — the LLM only proposes the 8 base metrics; the score is always computed server-side.</p>
          <div class="flex gap-2" role="group" aria-label="Severity scoring">
            {#each [['dread', 'DREAD only'], ['cvss', 'CVSS only'], ['both', 'Both']] as [val, label]}
              <button type="button" on:click={() => scoringMethod = val}
                aria-pressed={scoringMethod === val}
                class="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-mono rounded-chip border transition-colors
                  {scoringMethod === val ? 'chip-accent' : 'chip-gray'}">
                {#if scoringMethod === val}<CheckMark />{/if}
                {label}
              </button>
            {/each}
          </div>
        </div>
      </div>

    {:else if step === 8}
      <div class="space-y-4">
        {#if (missingFiles.diagrams.length > 0 && diagramFiles.length === 0) || (missingFiles.manifest && !manifestFile)}
          <p role="status" class="rounded-panel border border-c-high/30 bg-c-high/5 px-3 py-2 text-xs text-c-text2">
            Files attached before the reload aren't attached any more:
            <span class="font-medium">{[...(diagramFiles.length === 0 ? missingFiles.diagrams : []), ...(!manifestFile && missingFiles.manifest ? [missingFiles.manifest] : [])].join(', ')}</span>.
            Go back to re-attach them, or run without them.
          </p>
        {/if}

        {#if providerKeyMissing}
          <div class="rounded-panel border border-c-high/40 bg-c-high/5 px-4 py-3 space-y-2">
            <div class="flex items-start gap-2">
              <svg class="w-4 h-4 text-c-high mt-0.5 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>
              <div>
                <p class="text-sm font-medium text-c-high">No API key configured for {providerLabel}</p>
                <p class="text-xs text-c-muted mt-0.5">The pipeline can't reach {providerLabel} without a key. Add one in Settings, then come back to run.</p>
              </div>
            </div>
            <a href="/settings" use:link class="inline-block text-xs font-medium text-c-accent hover:underline">Open Settings →</a>
          </div>
        {/if}

        <dl class="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
          <dt class="text-c-muted">Title</dt>
          <dd class="text-c-text font-medium truncate">{title}</dd>
          <dt class="text-c-muted">Framework</dt>
          <dd class="font-mono text-c-text2">{framework}</dd>
          <dt class="text-c-muted">Iterations</dt>
          <dd class="font-mono text-c-text2">{iterationCount}</dd>
          <dt class="text-c-muted">AI components</dt>
          <dd class="text-c-text2">{hasAiComponents ? 'Yes (MAESTRO enabled)' : 'No'}</dd>
          <dt class="text-c-muted">Scoring</dt>
          <dd class="text-c-text2 uppercase">{scoringMethod}</dd>
          <dt class="text-c-muted">Diagrams</dt>
          <dd class="text-c-text2">
            {#if diagramFiles.length > 0}
              {diagramFiles.map(d => d.name).join(', ')}
            {:else}
              —
            {/if}
          </dd>
          <dt class="text-c-muted">Code source</dt>
          <dd class="text-c-text2">{selectedCodeSourceId ? (readySources.find(s => s.id === selectedCodeSourceId)?.name ?? '—') : '—'}</dd>
          <dt class="text-c-muted">Dependencies</dt>
          <dd class="text-c-text2">
            {#if manifestFile}
              {manifestFile.name}{lockfileFile ? ' + lockfile' : ''} ({depsSourceMode === 'both' ? 'deep' : 'fast'})
            {:else if selectedCodeSourceId && useCodeSourceManifest}
              From code source ({depsSourceMode === 'both' ? 'deep' : 'fast'})
            {:else}
              —
            {/if}
          </dd>
          <dt class="text-c-muted">Assumptions</dt>
          <dd class="text-c-text2">{assumptions.length > 0 ? assumptions.length + ' added' : '—'}</dd>
        </dl>

        {#if llmDescriptionGaps.length > 0 || llmAssumptionsGaps.length > 0 || llmContradictions.length > 0 || llmAnalysisLoading}
          <div class="space-y-2 pt-2 border-t border-c-border">
            <p class="text-xs font-medium text-c-muted">Pre-flight analysis</p>
            <PreFlightPanel title="Description" loading={llmAnalysisLoading} gaps={llmDescriptionGaps} collapsed={llmDescriptionGaps.length === 0} />
            <PreFlightPanel title="Assumptions" loading={llmAnalysisLoading} gaps={llmAssumptionsGaps} collapsed={llmAssumptionsGaps.length === 0} />
            {#if llmContradictions.length > 0 || llmAnalysisLoading}
              <PreFlightPanel title="Consistency" loading={llmAnalysisLoading} gaps={[]} contradictions={llmContradictions} {llmSkipped} />
            {/if}
          </div>
        {/if}

        <div class="flex items-start gap-3 pt-2 border-t border-c-border">
          <input id="strict-mode" type="checkbox" bind:checked={strictMode}
            class="mt-0.5 h-4 w-4 rounded border-c-border text-c-accent focus:ring-c-accent" />
          <label for="strict-mode" class="cursor-pointer">
            <p class="text-sm font-medium text-c-text2">Block run on error-severity gaps</p>
            <p class="text-xs text-c-muted mt-0.5">When enabled, the Run button is disabled if the AI analysis found any error-severity gaps or contradictions.</p>
          </label>
        </div>

        {#if strictBlocked}
          <p class="text-xs text-c-critical font-medium">✗ Run blocked — fix the error-severity gaps above or disable strict mode.</p>
        {/if}

        <p class="text-xs text-c-faint pt-2 border-t border-c-border">
          The pipeline will run {iterationCount} iteration{iterationCount !== 1 ? 's' : ''} of threat generation. You'll see live progress on the next screen.
        </p>
      </div>
    {/if}
  </Wizard>
</div>
