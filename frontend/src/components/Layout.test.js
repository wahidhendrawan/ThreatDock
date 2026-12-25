import React from 'react';
import { render, screen } from '@testing-library/react';
import Layout from './Layout';

jest.mock('react-router-dom', () => ({
  NavLink: ({ to, children, className }) => (
    <a href={to} className={typeof className === 'function' ? className({ isActive: false }) : className}>{children}</a>
  ),
  Outlet: () => null
}));

const USER = { name: 'Analyst', role: 'editor', email: 'analyst@example.com' };

function renderLayout() {
  return render(
    <Layout user={USER} onLogout={jest.fn()}>
      <div>page content</div>
    </Layout>
  );
}

describe('Layout navigation', () => {
  test('exposes the Security Graph entry in the sidebar', () => {
    renderLayout();
    const link = screen.getByRole('link', { name: 'Security Graph' });
    expect(link).toHaveAttribute('href', '/graph');
    expect(screen.getByText('page content')).toBeInTheDocument();
  });

  test('keeps the existing triage entry alongside the graph link', () => {
    renderLayout();
    expect(screen.getByRole('link', { name: 'Triage & Handoff' })).toHaveAttribute('href', '/triage');
    expect(screen.getByRole('link', { name: 'Security Alerts' })).toHaveAttribute('href', '/alerts');
    expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
  });
});
