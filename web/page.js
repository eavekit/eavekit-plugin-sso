// 现成的“能用这里登录的”页，在后台安装时由插件管理加载。接住别的程序送来的人，要站点在登录页照 index.js 写
import { h, reactive } from 'vue'
import { definePlugin } from 'eavekit-web'
import { createSso, ssoPlugin } from './index.js'
import { ago, page } from './parts.js'

export const createPage = host => {
  const sso = createSso(host, { reactive }), { s } = sso
  return page('sso', '能用这里登录的', {
    load: () => sso.load(), fresh: true,
    view: k => [
      s.apps.length ? h('ul', s.apps.map(a => k.row(a.id, a.name, [a.hosts.join('，'), a.used ? `${ago(a.used)}登录过` : '还没登录过']))) : k.none('还没有登记别的程序，在服务器的配置里加'),
      h('p', ['发行方地址，别的程序要填它：', h('code', s.issuer)])
    ]
  })
}

export default host => definePlugin(ssoPlugin({ menus: [{ path: '/sso', title: '单点登录', component: createPage(host) }] }))
