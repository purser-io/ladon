import { useState, useMemo, useEffect } from 'react'
import { 
  Search, Plus, Edit, Trash2, User as UserIcon, Users
} from 'lucide-react'
import { useLoading } from '../contexts/LoadingContext'
import { useErrorHandler } from '../components/ErrorBoundary'
import { userAPI } from '../services/userAPI'
import RoleBadge from '../components/RoleBadge'
import { Card } from '../components/Card'
import { Modal } from '../components/ui/Modal'
import { ConfirmDialog } from '../components/ui/ConfirmDialog'
import { formatRelative, formatDateTime } from '../lib/utils'

interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'user' | 'viewer'
  status: 'active' | 'disabled' | 'pending'
  createdAt: string
  lastLogin?: string
  groups?: string[]
  permissions?: string[]
  authSource?: 'local' | 'oidc'
}

interface UserFormState {
  username: string
  email: string
  password?: string
  role: 'admin' | 'user' | 'viewer'
  status: 'active' | 'disabled' | 'pending'
  groups: string[]
}

export default function UsersPage() {
  const { showLoading, hideLoading } = useLoading()
  const { handleError } = useErrorHandler()
  const [users, setUsers] = useState<User[]>([])
  const [loading, setLoading] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  const [filterRole, setFilterRole] = useState<string>('all')
  const [filterStatus, setFilterStatus] = useState<string>('all')
  const [currentPage, setCurrentPage] = useState(1)
  const [isFormOpen, setIsFormOpen] = useState(false)
  const [editingUser, setEditingUser] = useState<User | null>(null)
  const [deleteConfirmUser, setDeleteConfirmUser] = useState<User | null>(null)
  const itemsPerPage = 10

  const handlePageChange = (page: number) => {
    setCurrentPage(page)
  }

  const loadUsers = async () => {
    setLoading(true)
    showLoading('Loading users...')
    
    try {
      const response = await userAPI.listUsers({
        search: searchQuery || undefined,
        role: filterRole !== 'all' ? filterRole : undefined,
        status: filterStatus !== 'all' ? filterStatus : undefined,
      })
      
      if (response.error) {
        handleError(response.error)
      } else if (response.data) {
        setUsers(response.data)
      }
    } catch (error) {
      handleError(error as Error)
    } finally {
      setLoading(false)
      hideLoading()
    }
  }

  // Initial load
  useEffect(() => {
    loadUsers()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Filter users
  const filteredUsers = useMemo(() => {
    return users.filter(user => {
      const matchesSearch = user.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
                           user.email.toLowerCase().includes(searchQuery.toLowerCase())
      const matchesRole = filterRole === 'all' || user.role === filterRole
      const matchesStatus = filterStatus === 'all' || user.status === filterStatus
      return matchesSearch && matchesRole && matchesStatus
    })
  }, [users, searchQuery, filterRole, filterStatus])

  // Pagination
  const totalPages = Math.ceil(filteredUsers.length / itemsPerPage)
  const paginatedUsers = filteredUsers.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  )

  // Form state
  const [formData, setFormData] = useState<UserFormState>({
    username: '',
    email: '',
    password: '',
    role: 'user',
    status: 'active',
    groups: []
  })

  const handleInputChange = (field: keyof UserFormState, value: any) => {
    setFormData(prev => ({ ...prev, [field]: value }))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    showLoading(editingUser ? 'Updating user...' : 'Creating user...')
    
    try {
      if (editingUser) {
        const response = await userAPI.updateUser(editingUser.username, {
          email: formData.email,
          role: formData.role,
          status: formData.status,
          password: formData.password || undefined,
          groups: formData.groups.length > 0 ? formData.groups : undefined,
        })
        
        if (response.error) {
          handleError(response.error)
        } else {
          setUsers(prev => prev.map(u => u.username === editingUser.username ? { ...u, ...response.data } : u))
        }
      } else {
        const response = await userAPI.createUser({
          username: formData.username,
          email: formData.email,
          password: formData.password || '',
          role: formData.role,
          status: formData.status,
          groups: formData.groups.length > 0 ? formData.groups : undefined,
        })
        
        if (response.error) {
          handleError(response.error)
        } else {
          const newUser = response.data as User
          setUsers(prev => [...prev, newUser])
        }
      }
      setIsFormOpen(false)
      setEditingUser(null)
      setFormData({ username: '', email: '', password: '', role: 'user', status: 'active', groups: [] })
    } catch (error) {
      handleError(error as Error)
    } finally {
      hideLoading()
    }
  }

  const handleDeleteUser = async () => {
    if (!deleteConfirmUser) return
    
    showLoading('Deleting user...')
    
    try {
      const response = await userAPI.deleteUser(deleteConfirmUser.username)
      
      if (response.error) {
        handleError(response.error)
      } else {
        setUsers(prev => prev.filter(u => u.username !== deleteConfirmUser.username))
      }
    } catch (error) {
      handleError(error as Error)
    } finally {
      hideLoading()
      setDeleteConfirmUser(null)
    }
  }

  const handleEditUser = (user: User) => {
    setEditingUser(user)
    setFormData({
      username: user.username,
      email: user.email,
      role: user.role,
      status: user.status,
      groups: user.groups || [],
      password: ''
    })
    setIsFormOpen(true)
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex items-center justify-between mb-6">
          <div className="space-y-1">
            <h2 className="text-xl font-semibold">User Management</h2>
            <p className="text-sm text-foreground/60">Manage users, roles, and permissions</p>
          </div>
          <button 
            onClick={() => {
              setEditingUser(null)
              setFormData({ username: '', email: '', password: '', role: 'user', status: 'active', groups: [] })
              setIsFormOpen(true)
            }}
            className="flex items-center gap-2 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 transition-colors"
          >
            <Plus size={18} />
            <span>Add User</span>
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-4 mb-6">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-foreground/60" size={18} />
            <input
              type="text"
              aria-label="Search users" placeholder="Search users…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-10 pr-4 py-2 border border-border rounded-md bg-background text-foreground placeholder:text-foreground/60 focus:outline-none focus:ring-2 focus:ring-primary/20"
            />
          </div>
          <select
            aria-label="Filter by role"
            value={filterRole}
            onChange={(e) => setFilterRole(e.target.value)}
            className="px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
          >
            <option value="all">All Roles</option>
            <option value="admin">Admin</option>
            <option value="user">User</option>
            <option value="viewer">Viewer</option>
          </select>
          <select
            aria-label="Filter by status"
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
          >
            <option value="all">All Status</option>
            <option value="active">Active</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>

        {loading ? (
          <div className="p-8 text-center text-foreground/60">Loading users...</div>
        ) : filteredUsers.length === 0 ? (
          <div className="p-8 text-center text-foreground/60">
            <Users className="mx-auto mb-4 h-12 w-12 text-foreground/30" />
            <p>No users found</p>
            <p className="text-sm mt-1">Try adjusting your filters or add a new user</p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-border">
                    <th className="px-4 py-3 font-medium text-sm">Username</th>
                    <th className="px-4 py-3 font-medium text-sm">Email</th>
                    <th className="px-4 py-3 font-medium text-sm">Role</th>
                    <th className="px-4 py-3 font-medium text-sm">Status</th>
                    <th className="px-4 py-3 font-medium text-sm">Last Login</th>
                    <th className="px-4 py-3 font-medium text-sm text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {paginatedUsers.map((user) => (
                    <tr key={user.id} className="hover:bg-secondary/30 transition-colors">
                      <td className="px-4 py-3 font-medium text-foreground">
                        <div className="flex items-center gap-3">
                          <div className="w-8 h-8 rounded-full bg-primary/10 flex items-center justify-center text-primary">
                            <UserIcon size={16} />
                          </div>
                          {user.username}
                          {user.authSource === 'oidc' && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-medium uppercase tracking-wide bg-secondary text-foreground/70" title="Signs in through single sign-on; no local password">
                              SSO
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-foreground/80">{user.email}</td>
                      <td className="px-4 py-3">
                        <RoleBadge role={user.role} />
                      </td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-1 rounded-md text-xs font-medium ${
                          user.status === 'active' ? 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400' :
                          user.status === 'disabled' ? 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400' :
                          'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400'
                        }`}>
                          {user.status.charAt(0).toUpperCase() + user.status.slice(1)}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-foreground/60 text-sm">
                        {user.lastLogin ? <time dateTime={user.lastLogin} title={formatDateTime(user.lastLogin)}>{formatRelative(user.lastLogin)}</time> : 'Never'}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <button 
                            onClick={() => handleEditUser(user)}
                            className="p-2 hover:bg-secondary rounded-md text-foreground/60 hover:text-foreground transition-colors"
                            aria-label={`Edit ${user.username}`} title="Edit user"
                          >
                            <Edit size={16} />
                          </button>
                          <button 
                            onClick={() => setDeleteConfirmUser(user)}
                            className="p-2 hover:bg-secondary rounded-md text-foreground/60 hover:text-red-600 transition-colors"
                            aria-label={`Delete ${user.username}`} title="Delete user"
                          >
                            <Trash2 size={16} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="flex items-center justify-between px-6 py-4 mt-4 border-t border-border">
              <div className="text-sm text-foreground/60">
                Showing {((currentPage - 1) * itemsPerPage) + 1}-{Math.min(currentPage * itemsPerPage, filteredUsers.length)} of {filteredUsers.length} users
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => handlePageChange(currentPage - 1)}
                  disabled={currentPage === 1}
                  className="px-3 py-1.5 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  Previous
                </button>
                <div className="flex items-center gap-1">
                  {Array.from({ length: totalPages }, (_, i) => i + 1).map((page) => (
                    <button
                      key={page}
                      onClick={() => setCurrentPage(page)}
                      className={`w-8 h-8 flex items-center justify-center rounded-md text-sm ${
                        currentPage === page 
                          ? 'bg-primary text-primary-foreground' 
                          : 'hover:bg-secondary text-foreground'
                      }`}
                    >
                      {page}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => handlePageChange(currentPage + 1)}
                  disabled={currentPage === totalPages}
                  className="px-3 py-1.5 border border-border rounded-md text-sm hover:bg-secondary disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </Card>

      {/* User Form Modal */}
      <Modal open={isFormOpen} onClose={() => setIsFormOpen(false)} title={editingUser ? 'Edit user' : 'Add user'}>
<form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-sm font-medium mb-1">Username *</label>
                <input
                  type="text"
                  required
                  value={formData.username}
                  onChange={(e) => handleInputChange('username', e.target.value)}
                  className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  placeholder="Enter username"
                />
              </div>
              
              <div>
                <label className="block text-sm font-medium mb-1">Email *</label>
                <input
                  type="email"
                  required
                  value={formData.email}
                  onChange={(e) => handleInputChange('email', e.target.value)}
                  className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  placeholder="Enter email"
                />
              </div>
              
              <div>
                  <label className="block text-sm font-medium mb-1">{editingUser ? 'New Password' : 'Password *'}</label>
                  <input
                    type="password"
                    required={!editingUser}
                    minLength={8}
                    value={formData.password}
                    onChange={(e) => handleInputChange('password', e.target.value)}
                    className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                    placeholder={editingUser ? 'Leave blank to keep current password' : 'At least 8 characters'}
                  />
                </div>
              
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium mb-1">Role</label>
                  <select
                    value={formData.role}
                    onChange={(e) => handleInputChange('role', e.target.value)}
                    className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  >
                    <option value="admin">Admin</option>
                    <option value="user">User</option>
                    <option value="viewer">Viewer</option>
                  </select>
                </div>
                
                <div>
                  <label className="block text-sm font-medium mb-1">Status</label>
                  <select
                    value={formData.status}
                    onChange={(e) => handleInputChange('status', e.target.value)}
                    className="w-full px-4 py-2 border border-border rounded-md bg-background text-foreground focus:outline-none focus:ring-2 focus:ring-primary/20"
                  >
                    <option value="active">Active</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </div>
              </div>
              
              <div className="flex gap-3 mt-6">
                <button
                  type="button"
                  onClick={() => setIsFormOpen(false)}
                  className="flex-1 px-4 py-2 border border-border rounded-md hover:bg-secondary text-foreground"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="flex-1 px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90"
                >
                  {editingUser ? 'Update User' : 'Create User'}
                </button>
              </div>
            </form>
      </Modal>

      <ConfirmDialog
        open={deleteConfirmUser !== null}
        title="Delete user?"
        message={deleteConfirmUser ? `${deleteConfirmUser.username} will lose access immediately and their API tokens will be revoked.` : ''}
        confirmLabel="Delete user"
        destructive
        onConfirm={handleDeleteUser}
        onCancel={() => setDeleteConfirmUser(null)}
      />
    </div>
  )
}


