import { execFileSync } from 'node:child_process'
import { cpSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'

if (!process.env.BASEROW_SOURCE) {
  throw new Error('Set BASEROW_SOURCE to the Baserow source directory.')
}
const root = resolve(process.env.BASEROW_SOURCE)
const frontend = resolve(root, 'web-frontend')
const plugin = 'modules/baserow-oidc'
if (!existsSync(resolve(frontend, 'node_modules/.bin/nuxt'))) {
  throw new Error('Install Baserow frontend dependencies before building.')
}
cpSync(plugin, resolve(frontend, plugin), { recursive: true })
const options = {
  cwd: frontend,
  stdio: 'inherit',
  env: {
    ...process.env,
    ADDITIONAL_MODULES: [
      process.env.ADDITIONAL_MODULES,
      './' + plugin + '/module.js',
    ]
      .filter(Boolean)
      .join(','),
  },
}
switch (process.argv[2]) {
  case 'build':
    execFileSync('npm', ['run', 'build'], options)
    break
  case 'lint':
    execFileSync('node_modules/.bin/nuxt', ['prepare'], {
      ...options,
      env: { ...options.env, APP_ENV: 'dev' },
    })
    execFileSync(
      'web-frontend/node_modules/.bin/eslint',
      ['web-frontend/' + plugin],
      {
        ...options,
        cwd: root,
      }
    )
    break
  default:
    throw new Error('Expected build or lint.')
}
