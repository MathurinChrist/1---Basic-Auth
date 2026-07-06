document.getElementById('register-form').onsubmit = async e => {
  e.preventDefault();

  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const role = document.getElementById('role').value;

  const messageElement = document.getElementById('message');
  messageElement.className = '';
  messageElement.style.display = 'none';

  try {
    const response = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, role })
    });

    const responseText = await response.text();

    if (response.ok) {
      messageElement.className = 'message-success';
      messageElement.innerHTML = `<i class="bi bi-check-circle-fill me-2"></i>${responseText}`;

      sessionStorage.setItem('batName', username);
      sessionStorage.setItem('batPass', password);

      setTimeout(() => {
        window.location.href = '/bat-computer';
      }, 1500);
    } else {
      messageElement.className = 'message-error';
      messageElement.innerHTML = `<i class="bi bi-x-circle-fill me-2"></i>${responseText}`;
    }
  } catch (error) {
    messageElement.className = 'message-error';
    messageElement.innerHTML = `<i class="bi bi-wifi-off me-2"></i>Impossible de contacter le serveur central de la Batcave.`;
  }
};
