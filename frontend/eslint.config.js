import js from '@eslint/js'
import svelte from 'eslint-plugin-svelte'
import globals from 'globals'
import svelteConfig from './svelte.config.js'

export default [
  { ignores: ['dist/**', 'node_modules/**', 'public/**'] },

  js.configs.recommended,
  ...svelte.configs['flat/recommended'],

  {
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.browser, ...globals.node },
    },
    rules: {
      // `const { [id]: _, ...rest } = obj` is the standard omit-a-key idiom;
      // the discarded binding is never meant to be read.
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },

  {
    files: ['**/*.svelte'],
    languageOptions: {
      parserOptions: { svelteConfig },
    },
    rules: {
      // ESLint analyses a `$:` block as straight-line code, so it cannot see
      // that a value assigned at the end of the block is read at the top of
      // the *next* run (Results.svelte's `_wasRunning` latch, AdminUsers'
      // `fetched` guard). Every report in this codebase was a false positive.
      'no-useless-assignment': 'off',

      // RULES.md prescribes `$: isActive = (p) => p === $location` for a
      // legacy-mode helper that reads a store: a plain function called from
      // the template is not re-run when the store changes (App.svelte's nav
      // highlight). This rule flags exactly that pattern, and its suggestion
      // fixer also crashes on ESLint 10 (`isSpaceBetweenTokens` is gone).
      'svelte/no-reactive-functions': 'off',

      // The compiler's a11y checks (a11y_click_events_have_key_events,
      // a11y_no_static_element_interactions, …) reach ESLint only through
      // this rule; flat/recommended leaves it off.
      'svelte/valid-compile': 'error',

      // Off, from flat/recommended:
      // - require-each-key: 55 `{#each}` blocks over static constant lists
      //   (formats, DREAD dimensions, metric rows) that never reorder. A key
      //   only helps a list whose items move, and a wrong one is a runtime
      //   error (each_key_duplicate: DREAD has two "D" rows). Lists of
      //   records that do change are keyed already.
      // - infinite-reactive-loop: all 13 reports are `$:` blocks that call an
      //   async loader guarded against re-entry (Results.svelte's diagram
      //   cache/loading/error maps, the `_wasRunning` latch). The rule can't
      //   see the guard.
      'svelte/require-each-key': 'off',
      'svelte/infinite-reactive-loop': 'off',

      // Catches a mutable built-in Set/Map/Date/URL held as component state,
      // where mutations are invisible to the reactivity system. This is the
      // rule that independently flagged the plain Set in Review.svelte.
      'svelte/prefer-svelte-reactivity': 'error',

      // Guards against reassigning a value that a `$:` statement derives.
      // Note this only covers `$:`-declared values — it does NOT catch a
      // reactive block writing to a plain `let`.
      'svelte/no-reactive-reassign': 'error',
    },
  },

  {
    // Mermaid renders an SVG string that is placed into a bound container
    // and then annotated in place; there is no Svelte-managed markup inside
    // that container for the runtime to lose track of.
    files: ['src/components/DiagramView.svelte'],
    rules: { 'svelte/no-dom-manipulating': 'off' },
  },

  {
    files: ['**/*.test.js', 'src/setupTests.js'],
    languageOptions: { globals: globals.vitest },
  },
]
