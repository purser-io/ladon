import { useState, useMemo, useEffect } from 'react'
import { Search, Plus, Edit, Trash2, Users, Shield } from 'lucide-react'
import { useLoading } from '../contexts/LoadingContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { userAPI } from '../services/userAPI'
import { Modal } from '../components/ui/Modal'
import { ConfirmDialog } from '../components/ui/ConfirmDialog'

interface Group {
  id: string
  name: string
  description?: string
  members: string[]
  permissions?: string[]
  createdAt: string
}

const ALL_PERMISSIONS = ['read', 'write', 'delete', 'admin']

interface GroupFormState {
  name: string
  description: string
  permissions: string[]
  members: string
}

const emptyForm: GroupFormState = { name: '', description: '', permissions: ['read'], members: '' }

export default function Groups() {
  const { showLoading, hideLoading } = useLoading()
  const { handleError } = useErrorHandler()
  const [groups, setGroups] = useState<Group[]>([])
  const [loading, setLoading] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  const [currentPage, setCurrentPage] = useState(1)
  const [itemsPerPage] = useState(10)
  const [isFormOpen, setIsFormOpen] = useState(false)
  const [editingGroup, setEditingGroup] = useState<Group | null>(null)
  const [formData, setFormData] = useState<GroupFormState>(emptyForm)
  const [pendingDelete, setPendingDelete] = useState<string | null>(null)

  const loadGroups = async () => {
    setLoading(true)
    showLoading('Loading groups...')
    try {
      const response = await userAPI.listGroups()
      if (response.error) {
        handleError(response.error)
      } else if (response.data) {
        setGroups(response.data)
      }
    } catch (error) {
      handleError(error as Error)
    } finally {
      setLoading(false)
      hideLoading()
    }
  }

  useEffect(() => {
    loadGroups()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const filteredGroups = useMemo(() => {
    const q = searchQuery.toLowerCase()
    return groups.filter(
      (group) => group.name.toLowerCase().includes(q) || (group.description && group.description.toLowerCase().includes(q))
    )
  }, [groups, searchQuery])

  const totalPages = Math.max(1, Math.ceil(filteredGroups.length / itemsPerPage))
  const paginatedGroups = filteredGroups.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage)

  const openCreate = () => {
    setEditingGroup(null)
    setFormData(emptyForm)
    setIsFormOpen(true)
  }

  const openEdit = (group: Group) => {
    setEditingGroup(group)
    setFormData({
      name: group.name,
      description: group.description || '',
      permissions: group.permissions || [],
      members: group.members.join(', '),
    })
    setIsFormOpen(true)
  }

  const togglePermission = (perm: string) => {
    setFormData((prev) => ({
      ...prev,
      permissions: prev.permissions.includes(perm) ? prev.permissions.filter((p) => p !== perm) : [...prev.permissions, perm],
    }))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const members = formData.members
      .split(',')
      .map((m) => m.trim())
      .filter(Boolean)
    showLoading(editingGroup ? 'Updating group...' : 'Creating group...')
    try {
      const response = editingGroup
        ? await userAPI.updateGroup(editingGroup.name, { description: formData.description, permissions: formData.permissions, members })
        : await userAPI.createGroup({ name: formData.name, description: formData.description, permissions: formData.permissions, members })
      if (response.error) {
        handleError(response.error)
        return
      }
      setIsFormOpen(false)
      setEditingGroup(null)
      await loadGroups()
    } catch (error) {
      handleError(error as Error)
    } finally {
      hideLoading()
    }
  }

  const handleDeleteGroup = async () => {
    const groupName = pendingDelete
    if (!groupName) return
    showLoading('Deleting group...')
    try {
      const response = await userAPI.deleteGroup(groupName)
      if (response.error) {
        handleError(response.error)
      } else {
        setGroups((prev) => prev.filter((g) => g.name !== groupName))
      }
    } catch (error) {
      handleError(error as Error)
    } finally {
      hideLoading()
      setPendingDelete(null)
    }
  }

  const PermissionBadges = ({ permissions }: { permissions?: string[] }) => {
    if (!permissions || permissions.length === 0) return null
    const colors: Record<string, string> = {
      read: 'bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-400',
      write: 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400',
      admin: 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400',
      delete: 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400',
    }
    return (
      <div className="flex flex-wrap gap-1">
        {permissions.map((perm) => (
          <span key={perm} className={`px-2 py-0.5 rounded-md text-xs font-medium ${colors[perm] || 'bg-gray-100'}`}>
            {perm}
          </span>
        ))}
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Groups</h1>
          <p className="text-foreground/60">Group members inherit the group's permissions</p>
        </div>
        <button
          onClick={openCreate}
          className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 transition-colors"
        >
          <Plus size={18} />
          <span>Create Group</span>
        </button>
      </div>

      <div className="relative max-w-md">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-foreground/60" size={18} />
        <input
          type="text"
          aria-label="Search groups" placeholder="Search groups…"
          value={searchQuery}
          onChange={(e) => {
            setSearchQuery(e.target.value)
            setCurrentPage(1)
          }}
          className="w-full pl-10 pr-4 py-2 border border-border rounded-md bg-background text-foreground placeholder:text-foreground/60 focus:outline-none focus:ring-2 focus:ring-primary/20"
        />
      </div>

      <div className="space-y-4">
        {loading ? (
          <div className="p-8 text-center text-foreground/60">Loading groups...</div>
        ) : filteredGroups.length === 0 ? (
          <div className="p-8 text-center text-foreground/60">
            <Users className="mx-auto mb-4 h-12 w-12 text-foreground/30" />
            <p>No groups found</p>
            <p className="text-sm mt-1">Create a group to grant permissions to several users at once</p>
          </div>
        ) : (
          paginatedGroups.map((group) => (
            <div key={group.id} className="bg-card rounded-lg border border-border p-5 hover:shadow-md transition-shadow">
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-3 mb-2">
                    <Shield className="text-primary" size={20} />
                    <h3 className="text-lg font-semibold text-foreground">{group.name}</h3>
                    <span className="px-2 py-0.5 bg-secondary rounded-md text-xs text-foreground/60">
                      {group.members.length} {group.members.length === 1 ? 'member' : 'members'}
                    </span>
                  </div>
                  {group.description && <p className="text-sm text-foreground/60 mb-3 line-clamp-2">{group.description}</p>}
                  {group.members.length > 0 && (
                    <p className="text-xs text-foreground/60 mb-3 truncate">{group.members.join(', ')}</p>
                  )}
                  <PermissionBadges permissions={group.permissions} />
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => openEdit(group)}
                    className="p-2 hover:bg-secondary rounded-md text-foreground/60 hover:text-foreground transition-colors"
                    aria-label={`Edit group ${group.name}`} title="Edit group"
                  >
                    <Edit size={16} />
                  </button>
                  <button
                    onClick={() => setPendingDelete(group.name)}
                    className="p-2 hover:bg-secondary rounded-md text-foreground/60 hover:text-red-600 transition-colors"
                    aria-label={`Delete group ${group.name}`} title="Delete group"
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {filteredGroups.length > itemsPerPage && (
        <div className="flex items-center justify-between px-6 py-4">
          <div className="text-sm text-foreground/60">
            Showing {(currentPage - 1) * itemsPerPage + 1}-{Math.min(currentPage * itemsPerPage, filteredGroups.length)} of{' '}
            {filteredGroups.length} groups
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setCurrentPage(currentPage - 1)}
              disabled={currentPage === 1}
              className="px-3 py-1.5 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Previous
            </button>
            <button
              onClick={() => setCurrentPage(currentPage + 1)}
              disabled={currentPage === totalPages}
              className="px-3 py-1.5 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Next
            </button>
          </div>
        </div>
      )}

      <Modal open={isFormOpen} onClose={() => setIsFormOpen(false)} title={editingGroup ? 'Edit group' : 'Create group'}>
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-sm font-medium mb-1">Name *</label>
                <input
                  type="text"
                  required
                  disabled={!!editingGroup}
                  value={formData.name}
                  onChange={(e) => setFormData((prev) => ({ ...prev, name: e.target.value }))}
                  className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20 disabled:opacity-60"
                  placeholder="developers"
                />
              </div>
              <div>
                <label className="block text-sm font-medium mb-1">Description</label>
                <input
                  type="text"
                  value={formData.description}
                  onChange={(e) => setFormData((prev) => ({ ...prev, description: e.target.value }))}
                  className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  placeholder="What this group is for"
                />
              </div>
              <div>
                <label className="block text-sm font-medium mb-2">Permissions</label>
                <div className="flex flex-wrap gap-3">
                  {ALL_PERMISSIONS.map((perm) => (
                    <label key={perm} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={formData.permissions.includes(perm)} onChange={() => togglePermission(perm)} />
                      {perm}
                    </label>
                  ))}
                </div>
              </div>
              <div>
                <label className="block text-sm font-medium mb-1">Members</label>
                <input
                  type="text"
                  value={formData.members}
                  onChange={(e) => setFormData((prev) => ({ ...prev, members: e.target.value }))}
                  className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  placeholder="alice, bob (usernames, comma separated)"
                />
              </div>
              <div className="flex gap-3 mt-6">
                <button
                  type="button"
                  onClick={() => setIsFormOpen(false)}
                  className="flex-1 px-4 py-2 border border-border rounded-md hover:bg-secondary text-foreground"
                >
                  Cancel
                </button>
                <button type="submit" className="flex-1 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90">
                  {editingGroup ? 'Save Changes' : 'Create Group'}
                </button>
              </div>
            </form>
      </Modal>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete group?"
        message={`Members of “${pendingDelete}” keep their accounts but lose the group's permissions.`}
        confirmLabel="Delete group"
        destructive
        onConfirm={handleDeleteGroup}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  )
}
