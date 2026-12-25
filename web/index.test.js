import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createSso, ssoPlugin } from './index.js'

test('报名字、版本和菜单', () => {
  assert.deepEqual(ssoPlugin(), { name: 'sso', protocol: '0.1', requires: [], menus: [] })
})

test('没登录就等着，登录好了送回去，只送一次', async () => {
  const went = [], answers = [Object.assign(new Error('请先登录'), { status: 401 }), { to: 'https://notes.example.com/back?code=1' }]
  const api = { post: async (path, body) => { assert.deepEqual([path, body], ['/admin/sso/continue', { ticket: 'a=b' }]); const x = answers.shift(); if (x instanceof Error) throw x; return x } }
  const sso = createSso({ api }, { go: to => went.push(to) })
  assert.equal(sso.pick('#posts'), false)
  assert.equal(sso.pick('#sso=a=b'), true)
  await sso.pass()
  assert.deepEqual([sso.s.ticket, sso.s.error, went], ['a=b', '', []])
  await sso.pass()
  await sso.pass()
  assert.deepEqual(went, ['https://notes.example.com/back?code=1'])
})

test('过期了说出来，不跳走', async () => {
  const sso = createSso({ api: { post: async () => { throw Object.assign(new Error('等得太久了'), { status: 410 }) } } }, { go: () => assert.fail() })
  sso.pick('#sso=x')
  await sso.pass()
  assert.equal(sso.s.error, '等得太久了')
})
