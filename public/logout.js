function logout() {
  sessionStorage.removeItem('batName');
  sessionStorage.removeItem('batPass');

  fetch('/logout', {
    headers: { 'Authorization': 'Basic logout:logout' }
  })
    .catch(() => { })
    .finally(() => {
      window.location.href = '/register.html';
    });
}
