import { createContext, useContext } from 'react'

export interface AuthContextValue {
  authEnabled: boolean
  logout: () => Promise<void>
}

export const AuthContext = createContext<AuthContextValue>({
  authEnabled: false,
  logout: async () => {},
})

export function useAuth(): AuthContextValue {
  return useContext(AuthContext)
}
