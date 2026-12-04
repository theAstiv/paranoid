import forms from '@tailwindcss/forms'

// Tailwind 4 reads this through `@config` in src/app.css. It stays a JS file
// because src/lib/contrast.test.js and diagram_theme.test.js import the c-*
// palette from it.
/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{svelte,js}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['IBM Plex Sans', 'system-ui', 'sans-serif'],
        mono: ['IBM Plex Mono', 'Menlo', 'monospace'],
      },
      colors: {
        // src/lib/diagram_theme.js duplicates the relevant hex values below
        // for mermaid's themeVariables (no CSS custom properties exist to
        // read these from at runtime) — keep the two in sync by hand.
        c: {
          bg:             '#0A0E16',
          sidebar:        '#0C111A',
          panel:          '#111722',
          panel2:         '#0F1521',
          input:          '#0C111A',
          well:           '#0C1119',
          border:         '#1E2738',
          'border-soft':  '#1A2333',
          'border-strong':'#232C3D',
          divider:        '#161E2B',
          text:           '#E7EDF5',
          text2:          '#C6D0DE',
          text3:          '#B8C2D0',
          muted:          '#7A8699',
          // faint is text (WCAG 1.4.3, >= 4.5:1) and faint2 is icons/dots
          // (1.4.11, >= 3:1) on every surface above; lib/contrast.test.js
          // checks both. Was #5B6779 / #46505F (3.13:1 / 2.20:1 on panel).
          faint:          '#738196',
          faint2:         '#586578',
          accent:         '#2BD4C0',
          'accent-deep':  '#1B9C8E',
          blue:           '#4D9CFF',
          violet:         '#C084FC',
          green:          '#3FD0A8',
          critical:       '#FB6F84',
          high:           '#FFA552',
          medium:         '#F5D04E',
          low:            '#3FD0A8',
        },
      },
      borderRadius: {
        card:  '14px',
        panel: '10px',
        chip:  '6px',
        pill:  '20px',
      },
      keyframes: {
        'spin-k':  { '0%': { transform: 'rotate(0deg)' }, '100%': { transform: 'rotate(360deg)' } },
        blink:     { '0%, 100%': { opacity: '1' }, '50%': { opacity: '0.15' } },
        pulseDot:  {
          '0%, 100%': { boxShadow: '0 0 0 0 rgba(63,208,168,0.5)' },
          '50%':      { boxShadow: '0 0 0 4px rgba(63,208,168,0)' },
        },
        popIn:     {
          '0%':   { opacity: '0', transform: 'translateY(-6px) scale(0.98)' },
          '100%': { opacity: '1', transform: 'translateY(0) scale(1)' },
        },
      },
      animation: {
        'spin-slow': 'spin-k 0.9s linear infinite',
        blink:       'blink 1.1s steps(2, end) infinite',
        'pulse-dot': 'pulseDot 2s ease-in-out infinite',
        'pop-in':    'popIn 0.16s ease-out',
      },
    },
  },
  plugins: [forms],
}
