import './bootstrap';

document.querySelector('#draft-ai')?.addEventListener('click', async () => {
  const form = document.querySelector('#finding-form');
  const button = document.querySelector('#draft-ai');
  const data = Object.fromEntries(new FormData(form).entries());
  button.disabled = true;
  button.textContent = 'Drafting...';
  try {
    const response = await fetch('/ai/draft', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
        'Accept': 'application/json',
      },
      body: JSON.stringify(data),
    });
    const result = await response.json();
    form.querySelector("[name='remediation']").value = result.remediation || '';
  } finally {
    button.disabled = false;
    button.textContent = 'Draft with AI assistant';
  }
});
