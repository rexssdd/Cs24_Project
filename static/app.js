document.querySelector("#draft-ai")?.addEventListener("click", async () => {
  const form = document.querySelector("#finding-form");
  const data = Object.fromEntries(new FormData(form).entries());
  const button = document.querySelector("#draft-ai");
  button.disabled = true;
  button.textContent = "Drafting...";

  try {
    const response = await fetch("/ai/draft", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data)
    });
    const result = await response.json();
    const remediation = form.querySelector("[name='remediation']");
    remediation.value = result.remediation;
  } finally {
    button.disabled = false;
    button.textContent = "Draft with local AI assistant";
  }
});
