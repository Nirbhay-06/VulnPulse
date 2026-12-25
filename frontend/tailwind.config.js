/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: 'rgb(var(--bg-surface) / <alpha-value>)',
          subtle: 'rgb(var(--bg-surface-subtle) / <alpha-value>)',
          elevated: 'rgb(var(--bg-surface-elevated) / <alpha-value>)',
        },
        canvas: 'rgb(var(--bg-canvas) / <alpha-value>)',
        line: 'rgb(var(--border-line) / <alpha-value>)',
        ink: {
          DEFAULT: 'rgb(var(--text-ink) / <alpha-value>)',
          muted: 'rgb(var(--text-ink-muted) / <alpha-value>)',
          faint: 'rgb(var(--text-ink-faint) / <alpha-value>)',
        },
        accent: {
          DEFAULT: 'rgb(var(--color-accent) / <alpha-value>)',
          hover: 'rgb(var(--color-accent-hover) / <alpha-value>)',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
