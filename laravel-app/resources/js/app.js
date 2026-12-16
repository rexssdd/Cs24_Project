const registration = document.getElementById('register-target');

if (registration) {
    const trigger = document.getElementById('open-registration');
    const registrationForm = registration.querySelector('form');

    trigger.addEventListener('click', () => registration.showModal());
    registration.querySelector('[data-close-registration]').addEventListener('click', () => registration.close());
    registration.addEventListener('close', () => trigger.focus());

    for (const preset of registration.querySelectorAll('[data-demo-port]')) {
        preset.addEventListener('click', () => {
            const port = preset.dataset.demoPort;
            registrationForm.elements.url.value = `http://127.0.0.1:${port}/`;
            registrationForm.elements.permitted_ports.value = port;
        });
    }

    if (registration.hasAttribute('data-open-on-load')) {
        registration.showModal();
    }
}

for (const form of document.querySelectorAll('[data-advisory-form], [data-busy-label]')) {
    const button = form.querySelector('button[type="submit"]');
    const label = button.textContent;
    const draftButton = form.querySelector('[data-zap-excerpt]');

    if (draftButton) {
        const excerpt = form.elements.evidence_excerpt;
        const approval = form.elements.approved_excerpt;

        excerpt.addEventListener('input', () => {
            approval.checked = false;
        });

        draftButton.addEventListener('click', () => {
            if (excerpt.value.trim() && excerpt.value !== draftButton.dataset.zapExcerpt
                && !window.confirm('Replace the current excerpt with the ZAP draft?')) {
                return;
            }

            excerpt.value = draftButton.dataset.zapExcerpt;
            approval.checked = false;
            excerpt.focus();
        });
    }

    form.addEventListener('submit', () => {
        button.disabled = true;
        button.textContent = form.dataset.busyLabel || 'Generating advisory…';
        form.setAttribute('aria-busy', 'true');
    });

    window.addEventListener('pageshow', () => {
        button.disabled = false;
        button.textContent = label;
        form.removeAttribute('aria-busy');
    });
}

for (const statusElement of document.querySelectorAll('[data-zap-poll-url]')) {
    const poll = async () => {
        try {
            const response = await fetch(statusElement.dataset.zapPollUrl, {
                headers: { Accept: 'application/json' },
                credentials: 'same-origin',
                cache: 'no-store',
            });
            if (!response.ok) {
                throw new Error('ZAP status request failed.');
            }

            const scan = await response.json();
            if (scan.status === 'Completed' || scan.status === 'Failed') {
                window.location.reload();
                return;
            }

            statusElement.textContent = scan.stage === 'queued'
                ? 'ZAP Baseline is queued for the scanner worker.'
                : 'ZAP Baseline is scanning the registered target; this can take several minutes.';
            window.setTimeout(poll, 3000);
        } catch {
            statusElement.textContent = 'Could not refresh ZAP Baseline status. Reload this page to retry.';
        }
    };

    window.setTimeout(poll, 3000);
}
