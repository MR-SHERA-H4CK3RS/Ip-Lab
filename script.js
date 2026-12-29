"use strict";
const $ = (id) => document.getElementById(id);
const fields = ["version", "classification", "protocol", "timestamp", "source"];

function setState(state, label) {
  $("status").dataset.state = state;
  $("status").textContent = label;
}

async function detect() {
  $("again").disabled = true;
  setState("detecting", "Detecting");
  $("ip").textContent = "Checking…";
  fields.forEach((id) => { $(id).textContent = "-"; });
  $("explanation").textContent = "";
  try {
    const reply = await fetch("/api/detect", {
      cache: "no-store",
      headers: { "ngrok-skip-browser-warning": "1" },
      signal: AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined,
    });
    const data = await reply.json();
    if (data.status === "success") {
      setState("success", data.is_public ? "Success" : "Success (not a public address)");
      $("ip").textContent = data.ip;
      fields.forEach((id) => { $(id).textContent = data[id]; });
      $("explanation").textContent = data.explanation;
    } else {
      const unavailable = data.status === "unavailable";
      setState(unavailable ? "unavailable" : "error", unavailable ? "Unavailable" : "Error");
      $("ip").textContent = "No address to show";
      $("explanation").textContent = data.message;
    }
  } catch {
    setState("error", "Error");
    $("ip").textContent = "No address to show";
    $("explanation").textContent = "Could not reach the server. Check the connection and try again.";
  }
  $("again").disabled = false;
}

$("again").addEventListener("click", detect);
detect();
