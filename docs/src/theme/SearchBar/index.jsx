import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useHistory } from '@docusaurus/router';
import clsx from 'clsx';

import styles from './styles.module.css';
import { INDEX_MISSING, usePagefind } from './usePagefind';

export default function SearchBar() {
  const [isOpen, setIsOpen] = useState(false);
  const [isMac, setIsMac] = useState(false);
  const [mounted, setMounted] = useState(false);
  const overlayRef = useRef(null);
  const openerRef = useRef(null);
  const navigatedRef = useRef(false);
  const history = useHistory();
  const { containerRef, error } = usePagefind({ enabled: isOpen });

  // Close modal on SPA navigation (user clicked a search result).
  useEffect(() => history.listen(() => {
    navigatedRef.current = true;
    setIsOpen(false);
  }), [history]);

  // Detect the platform after hydration so server and first client render match.
  // Render the modal through a portal only in the browser.
  useEffect(() => {
    setIsMac(navigator.platform.startsWith('Mac'));
    setMounted(true);
  }, []);

  // While open: remember the opener, make the page inert, and restore focus
  // to the opener on close unless the user navigated away.
  useEffect(() => {
    if (!isOpen) return undefined;
    navigatedRef.current = false;
    openerRef.current = document.activeElement;
    const app = document.getElementById('__docusaurus');
    app?.setAttribute('inert', '');
    return () => {
      app?.removeAttribute('inert');
      if (!navigatedRef.current) openerRef.current?.focus?.();
    };
  }, [isOpen]);

  // Keep Tab and Shift+Tab inside the modal.
  const trapFocus = useCallback((e) => {
    if (e.key !== 'Tab') return;
    const items = [...overlayRef.current.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])',
    )].filter((el) => el.offsetParent !== null);
    if (items.length === 0) return;
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    if (!overlayRef.current.contains(active)) {
      e.preventDefault();
      first.focus();
    } else if (e.shiftKey && active === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  }, []);

  const closeModal = useCallback(() => setIsOpen(false), []);
  const toggleModal = useCallback(() => setIsOpen((prev) => !prev), []);
  const openModal = useCallback(() => setIsOpen(true), []);

  // Cmd/Ctrl+K toggles the modal; Escape closes it.
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        toggleModal();
      }
      if (e.key === 'Escape') {
        closeModal();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [closeModal, toggleModal]);

  return (
    <>
      <button
        className={styles.trigger}
        onClick={openModal}
        aria-label="Open search"
      >
        <SearchIcon />
        <span>Search</span>
        <kbd>{isMac ? '⌘K' : 'Ctrl+K'}</kbd>
      </button>

      {mounted && createPortal(
      <div
        className={clsx(styles.overlay, isOpen && styles.overlayOpen)}
        onClick={(e) => e.target === e.currentTarget && closeModal()}
        ref={overlayRef}
        onKeyDown={trapFocus}
        role="dialog"
        aria-modal="true"
        aria-label="Search"
        aria-hidden={!isOpen}
      >
        <div className={styles.modal}>
          {error === INDEX_MISSING && (
            <div className={styles.notice}>
              <strong>Search index not found.</strong>
              <p>
                Search uses Pagefind, which indexes the built site.
              </p>
              <p>Run <code>npm run build</code>, then <code>npm run serve</code>.</p>
            </div>
          )}
          {error && error !== INDEX_MISSING && (
            <div className={styles.notice}>Search failed to load. Try reloading the page.</div>
          )}
          <div ref={containerRef} className={clsx(styles.searchContainer, 'pagefind-search')} />
        </div>
      </div>,
        document.body,
      )}
    </>
  );
}

function SearchIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
      <path fillRule="evenodd" d="M8 4a4 4 0 100 8 4 4 0 000-8zM2 8a6 6 0 1110.89 3.476l4.817 4.817a1 1 0 01-1.414 1.414l-4.816-4.816A6 6 0 012 8z" clipRule="evenodd" />
    </svg>
  );
}
