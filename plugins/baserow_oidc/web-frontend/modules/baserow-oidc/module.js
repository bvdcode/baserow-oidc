import { addPlugin, createResolver, defineNuxtModule } from 'nuxt/kit'
import { locales } from '../../config/locales.js'

export default defineNuxtModule({
  meta: { name: 'baserow-oidc' },
  setup(options, nuxt) {
    const { resolve } = createResolver(import.meta.url)
    addPlugin({ src: resolve('./plugin.js') })
    nuxt.hook('i18n:registerModule', (register) => {
      register({ langDir: resolve('./locales'), locales })
    })
  },
})
