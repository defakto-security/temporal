import React, { useCallback, useEffect, useState } from 'react';
import { useHistory } from '@docusaurus/router';
import clsx from 'clsx';

import styles from './styles.module.css';
import { INDEX_MISSING, usePagefind } from './usePagefind';

export default function SearchBar() {
  const [isOpen, setIsOpen] = useState(false);
  const history = useHistory();
  const { containerRef, error } = usePagefind({ enabled: isOpen });

  // Close modal on SPA navigation (user clicked a search result).
  useEffect(() => history.listen(() => setIsOpen(false)), [history]);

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

  const isMac = typeof navigator !== 'undefined' && navigator.platform.startsWith('Mac');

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

      <div
        className={clsx(styles.overlay, isOpen && styles.overlayOpen)}
        onClick={(e) => e.target === e.currentTarget && closeModal()}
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
      </div>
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
