// 现成的“单点登录应用”页，在后台安装时由插件管理加载。接住别的程序送来的人，要站点在登录页照 index.js 写
import { h, reactive } from 'vue'
import { createSso, ssoPlugin } from './index.js'
import { ago, inZone, page, t } from './parts.js'
import { words } from './text.js'

export const createPage = host => {
  inZone(host)
  const sso = createSso(host, { reactive }), { s } = sso
  return page('sso', () => t('page.title'), {
    load: () => sso.load(), fresh: true,
    view: k => [
      s.apps.length ? h('ul', s.apps.map(a => k.row(a.id, a.name, [t('hosts', { of: a.hosts }), a.used ? t('used', { ago: ago(a.used) }) : t('never')]))) : k.none(t('none')),
      h('p', [t('issuer'), h('code', s.issuer)])
    ]
  })
}

export default host => ssoPlugin({
  blocks: [{ id: 'all', path: '/sso', title: '单点登录', label: () => words(host)('page.title'), component: createPage(host), perm: 'sso:read', fits: ['page'] }] // i18n: 旧版框架只认 title
})
