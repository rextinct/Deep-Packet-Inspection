import { useCallback, useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";
const LIVE_URL = "ws://127.0.0.1:8000/ws/live";

async function request(path, options) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(body?.detail || `Backend request failed (${response.status})`);
  }
  return body;
}

export default function useBackend() {
  const [data, setData] = useState(null);
  const [connection, setConnection] = useState("Connecting");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    const snapshot = await request("/api/state");
    setData(snapshot);
    return snapshot;
  }, []);

  const perform = useCallback(async (path, body) => {
    try {
      const result = await request(path, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setError("");
      await refresh();
      return result;
    } catch (requestError) {
      setError(requestError.message);
      throw requestError;
    }
  }, [refresh]);

  useEffect(() => {
    let active = true;
    let socket;
    let reconnectTimer;
    let pollTimer;
    let retryDelay = 1000;

    const poll = async () => {
      if (!active || socket?.readyState === WebSocket.OPEN) return;
      try {
        const snapshot = await request("/api/state");
        if (active) {
          setData(snapshot);
          setConnection("Polling");
          setError("");
        }
      } catch (pollError) {
        if (active) {
          setConnection("Disconnected");
          setError(pollError.message);
        }
      }
    };

    const connect = () => {
      if (!active) return;
      setConnection("Connecting");
      try {
        socket = new WebSocket(LIVE_URL);
      } catch (socketError) {
        setConnection("Polling");
        setError(socketError.message);
        reconnectTimer = window.setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 10000);
        return;
      }
      socket.onopen = () => {
        retryDelay = 1000;
        setConnection("Live");
        setError("");
      };
      socket.onmessage = event => {
        try {
          setData(JSON.parse(event.data));
          setConnection("Live");
          setError("");
        } catch (parseError) {
          setError(`Could not read live backend snapshot: ${parseError.message}`);
        }
      };
      socket.onerror = () => setConnection("Polling");
      socket.onclose = () => {
        if (!active) return;
        setConnection("Polling");
        reconnectTimer = window.setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 10000);
      };
    };

    poll();
    pollTimer = window.setInterval(poll, 500);
    connect();
    return () => {
      active = false;
      window.clearTimeout(reconnectTimer);
      window.clearInterval(pollTimer);
      socket?.close();
    };
  }, []);

  const get = useCallback(async path => {
    try {
      const result = await request(path);
      setError("");
      return result;
    } catch (requestError) {
      setError(requestError.message);
      throw requestError;
    }
  }, []);

  return { data, connection, error, setError, refresh, perform, get };
}
