import { describe, it, expect, beforeEach } from 'vitest'
import { getAuthToken, currentUsername, authHeaders, API_BASE_URL } from '../services/api'

describe('auth helpers', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  it('returns an empty token when signed out', () => {
    expect(getAuthToken()).toBe('')
    expect(authHeaders()).toEqual({})
  })

  it('reads the session token written by AuthContext', () => {
    window.localStorage.setItem('auth_token', 'abc.def.ghi')
    expect(getAuthToken()).toBe('abc.def.ghi')
    expect(authHeaders({ 'Content-Type': 'application/json' })).toEqual({
      Authorization: 'Bearer abc.def.ghi',
      'Content-Type': 'application/json',
    })
  })

  it('derives the current username from the stored user', () => {
    expect(currentUsername()).toBe('')
    window.localStorage.setItem('auth_user', JSON.stringify({ username: 'alice', email: 'a@x' }))
    expect(currentUsername()).toBe('alice')
    window.localStorage.setItem('auth_user', 'not json')
    expect(currentUsername()).toBe('')
  })

  it('targets the /api prefix of the backend', () => {
    expect(API_BASE_URL.endsWith('/api')).toBe(true)
  })
})
