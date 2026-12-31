// 现成的“单点登录应用”页，在后台安装时由插件管理加载。接住别的程序送来的人，要站点在登录页照 index.js 写
import { h, reactive } from 'vue'
import { createSso, ssoPlugin } from './index.js'
import { ago, inZone, page } from './parts.js'

export const createPage = host => {
  inZone(host)
  const sso = createSso(host, { reactive }), { s } = sso
  return page('sso', '单点登录应用', {
    load: () => sso.load(), fresh: true,
    view: k => [
      s.apps.length ? h('ul', s.apps.map(a => k.row(a.id, a.name, [a.hosts.join('，'), a.used ? `上次登录：${ago(a.used)}` : '从未登录']))) : k.none('暂无应用，请在服务器配置中添加'),
      h('p', ['签发者地址（Issuer）：', h('code', s.issuer)])
    ]
  })
}

export default host => ssoPlugin({ blocks: [{ id: 'all', path: '/sso', title: '单点登录', component: createPage(host), perm: 'sso:read', fits: ['page'] }] })
