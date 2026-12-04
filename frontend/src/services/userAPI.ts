// User management API client for the Ladon web UI
// Communicates with Go backend REST API for user/group management

import { ApiResponse, API_BASE_URL, getAuthToken } from './api'

export interface User {
  id: string;
  username: string;
  email: string;
  role: 'admin' | 'user' | 'viewer';
  status: 'active' | 'disabled' | 'pending';
  createdAt: string;
  lastLogin?: string;
  groups?: string[];
  permissions?: string[];
}

export interface Group {
  id: string;
  name: string;
  description?: string;
  members: string[];
  permissions?: string[];
  createdAt: string;
}

export interface CreateUserRequest {
  username: string;
  email: string;
  password: string;
  role?: 'admin' | 'user' | 'viewer';
  status?: 'active' | 'disabled' | 'pending';
  groups?: string[];
}

export interface UpdateUserRequest {
  email?: string;
  password?: string;
  role?: 'admin' | 'user' | 'viewer';
  status?: 'active' | 'disabled' | 'pending';
  groups?: string[];
}

export interface CreateGroupRequest {
  name: string;
  description?: string;
  permissions?: string[];
  members?: string[];
}

export const userAPI = {
  // User Management
  listUsers: async (params?: { limit?: number; search?: string; role?: string; status?: string }): Promise<ApiResponse<User[]>> => {
    try {
      const url = new URL(`${API_BASE_URL}/users`, window.location.origin);
      if (params?.limit) url.searchParams.set('limit', params.limit.toString());
      if (params?.search) url.searchParams.set('search', params.search);
      if (params?.role) url.searchParams.set('role', params.role);
      if (params?.status) url.searchParams.set('status', params.status);
      
      const response = await fetch(url.toString(), {
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to list users', status: response.status };
      }
      return { data: data.items || data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  getUser: async (username: string): Promise<ApiResponse<User>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users/${username}`, {
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to get user', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  createUser: async (userData: CreateUserRequest): Promise<ApiResponse<User>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users`, {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getAuthToken()}` 
        },
        body: JSON.stringify(userData),
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to create user', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  updateUser: async (username: string, userData: UpdateUserRequest): Promise<ApiResponse<User>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users/${username}`, {
        method: 'PUT',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getAuthToken()}` 
        },
        body: JSON.stringify(userData),
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to update user', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  deleteUser: async (username: string): Promise<ApiResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users/${username}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      if (!response.ok) {
        return { error: 'Failed to delete user', status: response.status };
      }
      return { status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  // Group Management
  listGroups: async (params?: { limit?: number; search?: string }): Promise<ApiResponse<Group[]>> => {
    try {
      const url = new URL(`${API_BASE_URL}/groups`, window.location.origin);
      if (params?.limit) url.searchParams.set('limit', params.limit.toString());
      if (params?.search) url.searchParams.set('search', params.search);
      
      const response = await fetch(url.toString(), {
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to list groups', status: response.status };
      }
      return { data: data.items || data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  getGroup: async (groupName: string): Promise<ApiResponse<Group>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/groups/${groupName}`, {
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to get group', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  createGroup: async (groupData: CreateGroupRequest): Promise<ApiResponse<Group>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/groups`, {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getAuthToken()}` 
        },
        body: JSON.stringify(groupData),
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to create group', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  updateGroup: async (groupName: string, groupData: Partial<CreateGroupRequest>): Promise<ApiResponse<Group>> => {
    try {
      const response = await fetch(`${API_BASE_URL}/groups/${groupName}`, {
        method: 'PUT',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getAuthToken()}` 
        },
        body: JSON.stringify(groupData),
      });
      
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Failed to update group', status: response.status };
      }
      return { data, status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  deleteGroup: async (groupName: string): Promise<ApiResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/groups/${groupName}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      if (!response.ok) {
        return { error: 'Failed to delete group', status: response.status };
      }
      return { status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  // Add user to group
  addUserToGroup: async (username: string, groupName: string): Promise<ApiResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users/${username}/groups/${groupName}`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      if (!response.ok) {
        return { error: 'Failed to add user to group', status: response.status };
      }
      return { status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },

  // Remove user from group
  removeUserFromGroup: async (username: string, groupName: string): Promise<ApiResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/users/${username}/groups/${groupName}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${getAuthToken()}` },
      });
      
      if (!response.ok) {
        return { error: 'Failed to remove user from group', status: response.status };
      }
      return { status: response.status };
    } catch (error) {
      return { error: error instanceof Error ? error.message : 'Network error', status: 0 };
    }
  },
};
