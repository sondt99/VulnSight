// Bug-finding rules for the frontend sources and the Node tests: undeclared
// names, unreachable code, shadowed bindings, == vs ===. Formatting is left
// alone on purpose. static/app.js is generated from frontend/src, so the
// sources are what is linted.
//
//   npx eslint .
import globals from 'globals';
import tseslint from 'typescript-eslint';

const BUG_RULES = {
  'no-unreachable': 'error',
  'no-constant-condition': 'error',
  'no-dupe-keys': 'error',
  'no-duplicate-case': 'error',
  'no-self-compare': 'error',
  'no-template-curly-in-string': 'error',
  'no-unsafe-negation': 'error',
  'no-fallthrough': 'error',
  'eqeqeq': ['error', 'smart'],
  'no-var': 'error',
  'prefer-const': 'error',
  'no-eval': 'error',
  'no-implied-eval': 'error',
  'no-new-func': 'error',
  'no-script-url': 'error',
  'no-return-assign': 'error',
  'no-throw-literal': 'error',
};

export default [
  {
    // .venv holds Playwright's vendored bundles; static/app.js is generated.
    ignores: ['.venv/**', 'node_modules/**', 'static/app.js', 'osv_cache/**'],
  },
  ...tseslint.configs.recommended.map((config) => ({ ...config, files: ['frontend/src/**/*.ts'] })),
  {
    files: ['frontend/src/**/*.ts'],
    languageOptions: { globals: { ...globals.browser } },
    linterOptions: { reportUnusedDisableDirectives: true },
    rules: {
      ...BUG_RULES,
      '@typescript-eslint/no-shadow': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { args: 'none', caughtErrors: 'none' }],
    },
  },
  {
    files: ['frontend/*.mjs', 'eslint.config.mjs'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...globals.node } },
    rules: { 'no-undef': 'error', ...BUG_RULES },
  },
  {
    files: ['tests/**/*.js', 'tests/**/*.mjs'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...globals.node } },
    rules: { 'no-undef': 'error', 'no-unused-vars': ['error', { args: 'none' }], ...BUG_RULES },
  },
  // The frontend unit tests are TypeScript that Node runs directly; held to
  // the same rules as the sources they test.
  ...tseslint.configs.recommended.map((config) => ({ ...config, files: ['tests/frontend/**/*.ts'] })),
  {
    files: ['tests/frontend/**/*.ts'],
    languageOptions: { globals: { ...globals.node } },
    linterOptions: { reportUnusedDisableDirectives: true },
    rules: {
      ...BUG_RULES,
      // javascript: URLs are the hostile input these tests feed safeUrl().
      'no-script-url': 'off',
      '@typescript-eslint/no-shadow': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { args: 'none', caughtErrors: 'none' }],
    },
  },
];
