/**
 * Secure Web App — Client-Side JavaScript
 *
 * Features:
 *   - Password strength meter
 *   - Toast notifications
 *   - Delete confirmation modals
 *   - Navbar scroll effect
 *   - Smooth interactions
 */

document.addEventListener('DOMContentLoaded', () => {
    initNavbarScroll();
    initPasswordStrength();
    initDeleteModals();
    initAutoHideAlerts();
});


// ─── Navbar Scroll Effect ─────────────────────────────────────────────────────

function initNavbarScroll() {
    const navbar = document.querySelector('.navbar');
    if (!navbar) return;

    window.addEventListener('scroll', () => {
        navbar.classList.toggle('scrolled', window.scrollY > 10);
    }, { passive: true });
}


// ─── Password Strength Meter ──────────────────────────────────────────────────

function initPasswordStrength() {
    const passwordInput = document.getElementById('password');
    const strengthBar = document.querySelector('.strength-bar-fill');
    const strengthLabel = document.querySelector('.strength-label');

    if (!passwordInput || !strengthBar || !strengthLabel) return;

    passwordInput.addEventListener('input', () => {
        const { level, label } = evaluatePasswordStrength(passwordInput.value);

        // Remove all strength classes
        strengthBar.className = 'strength-bar-fill';
        strengthLabel.className = 'strength-label';

        if (passwordInput.value.length === 0) {
            strengthBar.style.width = '0%';
            strengthLabel.textContent = '';
            return;
        }

        // Add the appropriate class
        strengthBar.classList.add(level);
        strengthLabel.classList.add(level);
        strengthLabel.textContent = label;
    });
}

function evaluatePasswordStrength(password) {
    let score = 0;

    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    if (score <= 2) return { level: 'weak', label: 'Weak — Add uppercase, numbers, and symbols' };
    if (score <= 3) return { level: 'fair', label: 'Fair — Getting better, keep going' };
    if (score <= 4) return { level: 'good', label: 'Good — Almost there!' };
    return { level: 'strong', label: 'Strong — Excellent password!' };
}


// ─── Delete Confirmation Modals ───────────────────────────────────────────────

function initDeleteModals() {
    document.querySelectorAll('[data-delete-note]').forEach(button => {
        button.addEventListener('click', (e) => {
            e.preventDefault();
            showDeleteModal(button.dataset.deleteNote, button.dataset.noteTitle);
        });
    });
}

function showDeleteModal(noteId, noteTitle) {
    // Create modal overlay
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = `
        <div class="modal">
            <h3>🗑️ Delete Note</h3>
            <p>Are you sure you want to delete "<strong>${escapeHtml(noteTitle)}</strong>"? This action cannot be undone.</p>
            <div class="modal-actions">
                <button class="btn btn-outline" id="modal-cancel">Cancel</button>
                <button class="btn btn-danger" id="modal-confirm">Delete</button>
            </div>
        </div>
    `;

    document.body.appendChild(overlay);

    // Trigger animation
    requestAnimationFrame(() => overlay.classList.add('active'));

    // Event listeners
    overlay.querySelector('#modal-cancel').addEventListener('click', () => closeModal(overlay));
    overlay.querySelector('#modal-confirm').addEventListener('click', () => {
        // Submit the hidden delete form
        const form = document.getElementById(`delete-form-${noteId}`);
        if (form) form.submit();
    });

    // Close on overlay click
    overlay.addEventListener('click', (e) => {
        if (e.target === overlay) closeModal(overlay);
    });

    // Close on Escape key
    const escHandler = (e) => {
        if (e.key === 'Escape') {
            closeModal(overlay);
            document.removeEventListener('keydown', escHandler);
        }
    };
    document.addEventListener('keydown', escHandler);
}

function closeModal(overlay) {
    overlay.classList.remove('active');
    setTimeout(() => overlay.remove(), 300);
}


// ─── Auto-Hide Flash Alerts ───────────────────────────────────────────────────

function initAutoHideAlerts() {
    document.querySelectorAll('.alert').forEach(alert => {
        setTimeout(() => {
            alert.style.transition = 'opacity 0.5s ease, transform 0.5s ease';
            alert.style.opacity = '0';
            alert.style.transform = 'translateY(-10px)';
            setTimeout(() => alert.remove(), 500);
        }, 5000);
    });
}


// ─── Utility: HTML Escaping (XSS Prevention) ──────────────────────────────────

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
