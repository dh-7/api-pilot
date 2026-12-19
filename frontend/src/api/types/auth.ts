export type ProjectRole = 'admin' | 'maintainer' | 'viewer';

export interface UserRead {
  id: number;
  username: string;
  email: string | null;
  is_superadmin: boolean;
  is_active: boolean;
  must_change_password?: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AuthStatusResponse {
  auth_enabled: boolean;
  authenticated: boolean;
  user: UserRead | null;
  oidc_enabled?: boolean;
  oidc_provider_name?: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserRead;
}

export interface ProjectMemberRead {
  id: number;
  project_id: number;
  user_id: number;
  username: string;
  email: string | null;
  is_superadmin: boolean;
  role: ProjectRole;
  created_at: string;
}

export interface ApiTokenRead {
  id: number;
  project_id: number | null;
  user_id: number;
  name: string;
  token_prefix: string;
  role: ProjectRole;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface ApiTokenIssuedResponse extends ApiTokenRead {
  raw_token: string;
}
