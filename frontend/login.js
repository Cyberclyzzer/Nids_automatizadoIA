/**
 * login.js — Lógica de autenticación para el NIDS.
 *
 * Maneja login, registro, toggle de formularios,
 * almacenamiento de token JWT y redirección.
 */

const API_BASE = window.location.origin;
let isLoginMode = true;

// ═══════════════════════════════════════════════
// CHECK AUTH ON LOAD
// ═══════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', () => {
    // Verificar si ya hay sesión activa
    const token = localStorage.getItem('nids_token');
    if (token) {
        verifyToken(token);
    }

    // Generar partículas flotantes
    createParticles();
});

async function verifyToken(token) {
    try {
        const res = await fetch(`${API_BASE}/api/auth/me`, {
            headers: { 'Authorization': `Bearer ${token}` },
        });
        if (res.ok) {
            // Token válido, redirigir al dashboard
            window.location.href = '/';
        } else {
            // Token inválido, limpiar
            localStorage.removeItem('nids_token');
            localStorage.removeItem('nids_user');
        }
    } catch (e) {
        // Si el servidor no responde, permitir login
        console.log('Servidor no disponible para verificar token');
    }
}

// ═══════════════════════════════════════════════
// LOGIN
// ═══════════════════════════════════════════════

async function handleLogin(e) {
    e.preventDefault();

    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;

    if (!username || !password) {
        Swal.fire({
            icon: 'warning',
            title: 'Campos Requeridos',
            text: 'Ingresa tu usuario y contraseña',
            background: '#0F172A',
            color: '#E2E8F0',
            confirmButtonColor: '#3B82F6',
        });
        return;
    }

    setButtonLoading('btn-login', true);

    try {
        const res = await fetch(`${API_BASE}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password }),
        });

        const data = await res.json();

        if (res.ok) {
            // Guardar token y datos del usuario
            localStorage.setItem('nids_token', data.token);
            localStorage.setItem('nids_user', JSON.stringify(data.user));

            await Swal.fire({
                icon: 'success',
                title: '¡Bienvenido!',
                html: `<p style="color:#94A3B8">Acceso autorizado como <strong style="color:#60A5FA">${data.user.username}</strong></p>`,
                background: '#0F172A',
                color: '#E2E8F0',
                confirmButtonColor: '#10B981',
                timer: 2000,
                timerProgressBar: true,
                showConfirmButton: false,
            });

            window.location.href = '/';
        } else {
            Swal.fire({
                icon: 'error',
                title: 'Acceso Denegado',
                text: data.detail || 'Credenciales inválidas',
                background: '#0F172A',
                color: '#E2E8F0',
                confirmButtonColor: '#EF4444',
            });
        }
    } catch (e) {
        Swal.fire({
            icon: 'error',
            title: 'Error de Conexión',
            text: 'No se pudo conectar con el servidor. Verifica que esté activo.',
            background: '#0F172A',
            color: '#E2E8F0',
            confirmButtonColor: '#EF4444',
        });
    } finally {
        setButtonLoading('btn-login', false);
    }
}

// ═══════════════════════════════════════════════
// REGISTER
// ═══════════════════════════════════════════════

async function handleRegister(e) {
    e.preventDefault();

    const fullName = document.getElementById('reg-fullname').value.trim();
    const username = document.getElementById('reg-username').value.trim();
    const email = document.getElementById('reg-email').value.trim();
    const password = document.getElementById('reg-password').value;

    if (!username || !email || !password) {
        Swal.fire({
            icon: 'warning',
            title: 'Campos Requeridos',
            text: 'Completa todos los campos obligatorios',
            background: '#0F172A',
            color: '#E2E8F0',
            confirmButtonColor: '#3B82F6',
        });
        return;
    }

    if (password.length < 6) {
        Swal.fire({
            icon: 'warning',
            title: 'Contraseña Débil',
            text: 'La contraseña debe tener al menos 6 caracteres',
            background: '#0F172A',
            color: '#E2E8F0',
            confirmButtonColor: '#3B82F6',
        });
        return;
    }

    setButtonLoading('btn-register', true);

    try {
        const res = await fetch(`${API_BASE}/api/auth/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username,
                email,
                password,
                full_name: fullName,
            }),
        });

        const data = await res.json();

        if (res.ok) {
            localStorage.setItem('nids_token', data.token);
            localStorage.setItem('nids_user', JSON.stringify(data.user));

            await Swal.fire({
                icon: 'success',
                title: '¡Cuenta Creada!',
                html: `<p style="color:#94A3B8">Bienvenido al sistema, <strong style="color:#60A5FA">${data.user.username}</strong></p>`,
                background: '#0F172A',
                color: '#E2E8F0',
                confirmButtonColor: '#10B981',
                timer: 2000,
                timerProgressBar: true,
                showConfirmButton: false,
            });

            window.location.href = '/';
        } else {
            Swal.fire({
                icon: 'error',
                title: 'Error de Registro',
                text: data.detail || 'No se pudo crear la cuenta',
                background: '#0F172A',
                color: '#E2E8F0',
                confirmButtonColor: '#EF4444',
            });
        }
    } catch (e) {
        Swal.fire({
            icon: 'error',
            title: 'Error de Conexión',
            text: 'No se pudo conectar con el servidor.',
            background: '#0F172A',
            color: '#E2E8F0',
            confirmButtonColor: '#EF4444',
        });
    } finally {
        setButtonLoading('btn-register', false);
    }
}

// ═══════════════════════════════════════════════
// TOGGLE LOGIN / REGISTER
// ═══════════════════════════════════════════════

function toggleForm(e) {
    if (e) e.preventDefault();

    isLoginMode = !isLoginMode;

    const loginForm = document.getElementById('login-form');
    const registerForm = document.getElementById('register-form');
    const formTitle = document.getElementById('form-title');
    const formDesc = document.getElementById('form-desc');
    const toggleText = document.getElementById('toggle-text');

    if (isLoginMode) {
        loginForm.classList.remove('hidden');
        registerForm.classList.add('hidden');
        formTitle.textContent = 'Iniciar Sesión';
        formDesc.textContent = 'Accede al panel de operaciones de seguridad';
        toggleText.innerHTML = '¿No tienes cuenta? <a href="#" onclick="toggleForm(event)">Regístrate aquí</a>';
    } else {
        loginForm.classList.add('hidden');
        registerForm.classList.remove('hidden');
        formTitle.textContent = 'Crear Cuenta';
        formDesc.textContent = 'Regístrate para acceder al sistema NIDS';
        toggleText.innerHTML = '¿Ya tienes cuenta? <a href="#" onclick="toggleForm(event)">Inicia sesión</a>';
    }

    // Animación de transición
    const card = document.getElementById('login-form-card');
    card.style.animation = 'none';
    card.offsetHeight; // Trigger reflow
    card.style.animation = 'fadeInUp 0.4s ease-out';
}

// ═══════════════════════════════════════════════
// UTILITIES
// ═══════════════════════════════════════════════

function setButtonLoading(btnId, loading) {
    const btn = document.getElementById(btnId);
    const textSpan = btn.querySelector('.btn-text');
    const loadingSpan = btn.querySelector('.btn-loading');

    if (loading) {
        textSpan.classList.add('hidden');
        loadingSpan.classList.remove('hidden');
        btn.disabled = true;
    } else {
        textSpan.classList.remove('hidden');
        loadingSpan.classList.add('hidden');
        btn.disabled = false;
    }
}

function togglePassword(inputId, btn) {
    const input = document.getElementById(inputId);
    if (input.type === 'password') {
        input.type = 'text';
        btn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
    } else {
        input.type = 'password';
        btn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    }
}

function createParticles() {
    const container = document.getElementById('particles');
    if (!container) return;

    const colors = [
        'rgba(59, 130, 246, 0.4)',
        'rgba(139, 92, 246, 0.3)',
        'rgba(16, 185, 129, 0.3)',
    ];

    for (let i = 0; i < 30; i++) {
        const particle = document.createElement('div');
        particle.className = 'particle';
        particle.style.left = Math.random() * 100 + '%';
        particle.style.animationDuration = (8 + Math.random() * 12) + 's';
        particle.style.animationDelay = (Math.random() * 10) + 's';
        particle.style.width = (2 + Math.random() * 3) + 'px';
        particle.style.height = particle.style.width;
        particle.style.background = colors[Math.floor(Math.random() * colors.length)];
        container.appendChild(particle);
    }
}
