# Ladon - Frontend Unit Tests

This directory contains unit tests for the frontend application.

## Test Files

| File | Description |
|------|-------------|
| `setup.ts` | Test setup and configuration |
| `auth.test.ts` | Authentication context tests |
| `api.test.ts` | API service tests |
| `userAPI.test.ts` | User API service tests |
| `components.test.tsx` | Component rendering tests |

## Running Tests

```bash
# Run all tests
npm run test

# Run with coverage
npm run test:coverage

# Run in watch mode
npm run test:ui

# Run specific test file
npx vitest run src/test/auth.test.ts
```

## Test Configuration

Tests use:
- **Vitest** - Fast unit test framework
- **React Testing Library** - React component testing  
- **jsdom** - DOM environment for Node.js

## Writing Tests

### Component Tests

```typescript
import { render, screen } from '@testing-library/react'

test('renders component', () => {
  render(<MyComponent />)
  expect(screen.getByText('Hello')).toBeInTheDocument()
})
```

### API Tests

```typescript
import { vi } from 'vitest'

beforeEach(() => {
  vi.clearAllMocks()
})

test('fetches data', async () => {
  const mockFetch = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ data: [] }),
  })
  global.fetch = mockFetch
  
  const result = await fetchData()
  expect(mockFetch).toHaveBeenCalledWith('/api/data')
})
```

## Continuous Integration

Tests are run automatically on:
- Pull requests
- Merges to main branch
- Scheduled nightly builds
