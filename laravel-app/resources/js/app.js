for (const form of document.querySelectorAll('[data-advisory-form]')) {
    const button = form.querySelector('button[type="submit"]');
    const label = button.textContent;

    form.addEventListener('submit', () => {
        button.disabled = true;
        button.textContent = 'Generating advisory…';
        form.setAttribute('aria-busy', 'true');
    });

    window.addEventListener('pageshow', () => {
        button.disabled = false;
        button.textContent = label;
        form.removeAttribute('aria-busy');
    });
}
