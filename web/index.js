// 单点登录的前端：接住别的程序送来的人，登录好了再送回去。只有逻辑，页面由站点写
import { definePlugin } from 'eavekit-web'

export const ssoPlugin = ({ blocks = [] } = {}) => definePlugin({ name: 'sso', protocol: '0.1', blocks })

// 用 Vue 的站点把 reactive 传进来。go(地址) 默认就是跳过去
export const createSso = ({ api }, { reactive = x => x, go = to => location.assign(to) } = {}) => {
  const s = reactive({ ticket: '', apps: [], issuer: '', error: '' })
  return {
    s,
    /** apps 每一条是 { id, name, hosts, used }，used 是最近一次登录成功，毫秒，没有过是空的 */
    async load() { const got = await api.get('/admin/sso'); s.apps = got.apps; s.issuer = got.issuer },
    /** 地址是 #sso=一串 时收下来，返回收到没有。收到以后站点要把它从地址栏去掉 */
    pick(hash) {
      const ticket = hash.match(/^#sso=(.+)/)?.[1]
      if (ticket) Object.assign(s, { ticket, error: '' })
      return Boolean(ticket)
    },
    /** 登录好了就调。401 是还没登录，等登录好再来；要重新验证的（428）由站点的 api 先问人，再重发 */
    async pass() {
      if (!s.ticket) return
      s.error = ''
      try { const { to } = await api.post('/admin/sso/continue', { ticket: s.ticket }); s.ticket = ''; go(to) } catch (e) { if (e.status !== 401) s.error = e.message }
    },
    drop() { Object.assign(s, { ticket: '', error: '' }) }
  }
}
