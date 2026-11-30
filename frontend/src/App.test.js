import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte'
import { tick } from 'svelte'
import { get } from 'svelte/store'

// Every API call resolves to an empty list; the shell only needs to boot.
vi.mock('./lib/api.js', async (importOriginal) => {
  const actual = await importOriginal()
  return Object.fromEntries(
    Object.keys(actual).map(name => [name, vi.fn().mockResolvedValue([])]),
  )
})

import App from './App.svelte'
import { getConfig, fetchMe, listNotifications, listProjects, markNotificationRead } from './lib/api.js'
import { menuOpen, notification, notify, currentUser, config } from './lib/stores.js'

beforeEach(() => {
  vi.clearAllMocks()
  window.location.hash = '#/'
  menuOpen.set(null)
  notification.set(null)
  currentUser.set(null)
  config.set(null)
  getConfig.mockResolvedValue({ first_run: false })
  fetchMe.mockResolvedValue(null)
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 200 })))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App — toasts are announced (BB-102)', () => {
  it('keeps a polite live region in the page before any toast', async () => {
    render(App)
    const region = await screen.findByTestId('toast-region')
    expect(region.getAttribute('role')).toBe('status')
    expect(region.getAttribute('aria-live')).toBe('polite')
    expect(region.textContent.trim()).toBe('')
  })

  it('puts a new toast inside the region; an error one is also an alert', async () => {
    render(App)
    const region = await screen.findByTestId('toast-region')

    notify('error', 'Export failed: boom')
    await tick()

    expect(within(region).getByText('Export failed: boom')).toBeInTheDocument()
    expect(within(region).getByRole('alert')).toBeInTheDocument()

    notify('success', 'Settings saved')
    await tick()
    expect(within(region).getByText('Settings saved')).toBeInTheDocument()
    expect(within(region).queryByRole('alert')).toBeNull()
  })
})

describe('App — nav marks the current page (BB-106)', () => {
  it('sets aria-current="page" on the active nav link only, and follows the route', async () => {
    render(App)
    const models = await screen.findByRole('link', { name: 'Threat Models' })
    const dashboard = screen.getByRole('link', { name: 'Dashboard' })
    expect(models).toHaveAttribute('aria-current', 'page')
    expect(dashboard).not.toHaveAttribute('aria-current')

    window.location.hash = '#/dashboard'
    await waitFor(() => expect(dashboard).toHaveAttribute('aria-current', 'page'))
    expect(models).not.toHaveAttribute('aria-current')
    expect(document.querySelectorAll('nav [aria-current="page"]')).toHaveLength(1)
  })
})

describe('App — menus (BB-100)', () => {
  it.each([
    ['Switch project', 'project'],
    ['User menu', 'user'],
    ['Notifications', 'notif'],
  ])('%s: aria-expanded follows the menu and Escape closes it and refocuses the trigger', async (label, name) => {
    render(App)
    const trigger = await screen.findByRole('button', { name: label })
    expect(trigger.getAttribute('aria-haspopup')).toBe('menu')
    expect(trigger.getAttribute('aria-expanded')).toBe('false')

    await fireEvent.click(trigger)
    expect(get(menuOpen)).toBe(name)
    expect(trigger.getAttribute('aria-expanded')).toBe('true')

    await fireEvent.keyDown(window, { key: 'Escape' })

    expect(get(menuOpen)).toBeNull()
    expect(trigger.getAttribute('aria-expanded')).toBe('false')
    expect(document.activeElement).toBe(trigger)
  })

  it.each([
    ['Switch project', 'project'],
    ['User menu', 'user'],
    ['Notifications', 'notif'],
  ])('%s: tabbing out closes the menu; focus moving inside it does not', async (label, name) => {
    // Something focusable in every menu: other projects, the admin's
    // Instance settings link, a notification.
    listProjects.mockResolvedValueOnce([{ id: 'p2', name: 'Other', member_role: 'owner' }])
    listNotifications.mockResolvedValueOnce([{
      id: 'n1', title: 'A notification', is_read: 1, entity_type: 'model',
      entity_id: 'm1', model_id: 'm1', created_at: new Date().toISOString(),
    }])
    currentUser.set({ id: 'u1', username: 'alice', is_admin: true })
    render(App)
    await waitFor(() => expect(listNotifications).toHaveBeenCalled())
    await tick()
    const trigger = await screen.findByRole('button', { name: label })
    await fireEvent.click(trigger)
    expect(get(menuOpen)).toBe(name)
    // The wrapper holds both the trigger and the open menu.
    const wrapper = trigger.parentElement

    // From the trigger into the menu (its last button), and a click on
    // nothing focusable (relatedTarget null): the menu stays.
    const inside = [...wrapper.querySelectorAll('button, a')].at(-1)
    expect(inside).not.toBe(trigger)
    await fireEvent.focusOut(trigger, { relatedTarget: inside })
    expect(get(menuOpen)).toBe(name)
    await fireEvent.focusOut(inside, { relatedTarget: null })
    expect(get(menuOpen)).toBe(name)

    // To a link outside the menu: it closes.
    const elsewhere = screen.getByRole('link', { name: 'Dashboard' })
    await fireEvent.focusOut(inside, { relatedTarget: elsewhere })
    expect(get(menuOpen)).toBeNull()
    expect(trigger.getAttribute('aria-expanded')).toBe('false')
  })

  it('a focusout from one menu does not close another that is open', async () => {
    render(App)
    const user = await screen.findByRole('button', { name: 'User menu' })
    const notif = screen.getByRole('button', { name: 'Notifications' })
    menuOpen.set('notif')
    await tick()
    await fireEvent.focusOut(user, { relatedTarget: notif })
    expect(get(menuOpen)).toBe('notif')
  })

  it('ignores Escape when no menu is open', async () => {
    render(App)
    await screen.findByRole('button', { name: 'User menu' })
    await fireEvent.keyDown(window, { key: 'Escape' })
    expect(get(menuOpen)).toBeNull()
  })
})

describe('App — config needs a session (review S2)', () => {
  it('does not fetch config while nobody is signed in', async () => {
    window.location.hash = '#/register'
    render(App)
    await waitFor(() => expect(fetchMe).toHaveBeenCalled())
    await tick()
    expect(getConfig).not.toHaveBeenCalled()
    expect(window.location.hash).toBe('#/register')
  })

  it('fetches config once a user is current, and follows first_run to Settings', async () => {
    getConfig.mockResolvedValue({ first_run: true })
    fetchMe.mockImplementation(async () => {
      const user = { id: 'u-1', username: 'alice' }
      currentUser.set(user)
      return user
    })
    render(App)
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(window.location.hash).toBe('#/settings'))
  })
})

describe('App — sidebar version (review F1)', () => {
  it('shows the server version from config, not a hard-coded one', async () => {
    getConfig.mockResolvedValue({ first_run: false, version: '1.6.0' })
    fetchMe.mockImplementation(async () => {
      const user = { id: 'u-1', username: 'alice' }
      currentUser.set(user)
      return user
    })
    render(App)
    expect(await screen.findByText('v1.6.0')).toBeInTheDocument()
    expect(screen.queryByText('v1.5')).toBeNull()
  })

  it('shows no version before config has loaded', async () => {
    render(App)
    await screen.findByRole('button', { name: 'User menu' })
    expect(screen.queryByText(/^v\d/)).toBeNull()
  })
})

describe('App — New project under admin-only registration', () => {
  async function openSwitcher(user, registration) {
    getConfig.mockResolvedValue({ first_run: false, registration })
    fetchMe.mockImplementation(async () => { currentUser.set(user); return user })
    render(App)
    await waitFor(() => expect(getConfig).toHaveBeenCalled())
    await tick()
    await fireEvent.click(await screen.findByRole('button', { name: 'Switch project' }))
  }

  it('is offered to a member when registration is open', async () => {
    await openSwitcher({ id: 'u-1', username: 'alice', is_admin: false }, 'open')
    expect(screen.getByText('New project')).toBeInTheDocument()
  })

  it('is hidden from a member when only admins create accounts', async () => {
    await openSwitcher({ id: 'u-1', username: 'alice', is_admin: false }, 'admin_only')
    expect(screen.queryByText('New project')).toBeNull()
  })

  it('stays for an admin under admin_only', async () => {
    await openSwitcher({ id: 'u-1', username: 'root', is_admin: true }, 'admin_only')
    expect(screen.getByText('New project')).toBeInTheDocument()
  })
})

describe('App — instance Settings links are admin-only (BB-136)', () => {
  async function signIn(user) {
    fetchMe.mockImplementation(async () => { currentUser.set(user); return user })
    render(App)
    await waitFor(() => expect(getConfig).toHaveBeenCalled())
    await tick()
  }

  it('hides the Settings nav and menu link from a non-admin', async () => {
    await signIn({ id: 'u-1', username: 'alice', is_admin: false })
    expect(screen.queryByRole('link', { name: 'Settings' })).toBeNull()
    await fireEvent.click(screen.getByRole('button', { name: 'User menu' }))
    expect(screen.queryByRole('link', { name: 'Instance settings' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
  })

  it('shows both to an admin', async () => {
    await signIn({ id: 'u-1', username: 'root', is_admin: true })
    expect(screen.getByRole('link', { name: 'Settings' })).toBeInTheDocument()
    await fireEvent.click(screen.getByRole('button', { name: 'User menu' }))
    expect(screen.getByRole('link', { name: 'Instance settings' })).toBeInTheDocument()
  })
})

describe('App — notification clicks (BB-65)', () => {
  const unread = {
    id: 'n1', title: 'Alice replied to your comment on a threat', is_read: 0,
    entity_type: 'comment', entity_id: 'c1', model_id: 'm1', comment_entity_type: 'threat',
    created_at: new Date().toISOString(),
  }

  async function openBell(notifs) {
    listNotifications.mockResolvedValue(notifs)
    fetchMe.mockImplementation(async () => {
      const user = { id: 'u-1', username: 'bob' }
      currentUser.set(user)
      return user
    })
    render(App)
    await waitFor(() => expect(listNotifications).toHaveBeenCalled())
    await tick()
    await fireEvent.click(await screen.findByRole('button', { name: 'Notifications' }))
  }

  it('opens the page the notification is about, closes the panel and marks it read', async () => {
    await openBell([unread])

    await fireEvent.click(screen.getByText(unread.title))

    await waitFor(() => expect(window.location.hash).toBe('#/models/m1/review'))
    expect(get(menuOpen)).toBeNull()
    expect(markNotificationRead).toHaveBeenCalledWith('n1')
  })

  it('still navigates from a notification that is already read', async () => {
    await openBell([{ ...unread, is_read: 1, entity_type: 'model', entity_id: 'm2', model_id: 'm2' }])

    await fireEvent.click(screen.getByText(unread.title))

    await waitFor(() => expect(window.location.hash).toBe('#/models/m2'))
    expect(markNotificationRead).not.toHaveBeenCalled()
  })

  it('stays put when the entity is gone', async () => {
    await openBell([{ ...unread, entity_type: 'threat', model_id: null }])

    await fireEvent.click(screen.getByText(unread.title))

    await waitFor(() => expect(markNotificationRead).toHaveBeenCalledWith('n1'))
    expect(window.location.hash).toBe('#/')
    expect(get(menuOpen)).toBe('notif')
  })
})

describe('App — unknown routes and titles (BB-113, BB-109)', () => {
  it('shows a not-found page with a link home for an unknown hash', async () => {
    window.location.hash = '#/no/such/page'
    render(App)
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Go to Threat Models' })).toBeInTheDocument()
    await waitFor(() => expect(document.title).toBe('Page not found · Paranoid'))
  })

  it('titles the tab after the screen', async () => {
    window.location.hash = '#/settings'
    render(App)
    await waitFor(() => expect(document.title).toBe('Settings · Paranoid'))
  })
})

describe('App — skip link (BB-108)', () => {
  it('is the first tab stop, and hidden until focused', async () => {
    render(App)
    const skip = await screen.findByRole('link', { name: 'Skip to content' })
    const tabbable = document.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])',
    )
    expect(tabbable[0]).toBe(skip)
    expect(skip).toHaveClass('sr-only', 'focus:not-sr-only')
  })

  it('moves focus to the main content without changing the route', async () => {
    window.location.hash = '#/dashboard'
    render(App)
    const skip = await screen.findByRole('link', { name: 'Skip to content' })
    skip.focus()

    // dispatchEvent returns false when the default (following "#content",
    // which the router reads as a route) was prevented.
    const followed = await fireEvent.click(skip)
    expect(followed).toBe(false)

    const main = screen.getByRole('main')
    expect(main.id).toBe('content')
    expect(document.activeElement).toBe(main)
    expect(window.location.hash).toBe('#/dashboard')
  })

  it('is not on the standalone login page, which has no sidebar to skip', async () => {
    window.location.hash = '#/login'
    render(App)
    await waitFor(() => expect(fetchMe).toHaveBeenCalled())
    expect(screen.queryByRole('link', { name: 'Skip to content' })).toBeNull()
  })
})
