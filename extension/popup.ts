async function fetchHealth(): Promise<string> {

    try {
        const res = await fetch("http://localhost:8080/api/health")
        if (!res.ok) throw new Error(`HTTP Error: ${res.status}`)

        const data = await res.json();
        return data.status
    } catch (err) {
        console.error('Failed to fetch on startup:', err);
        return "Unavailable"
    }
}

async function setHealth() {
   var healthClass = document.querySelector(".health")
   if (healthClass != null) {
    healthClass.textContent = await fetchHealth()
   }
}

document.addEventListener("DOMContentLoaded", setHealth)