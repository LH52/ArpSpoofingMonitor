import { useState, useEffect, useRef } from 'react';
import './App.css';

const API_URL = 'http://localhost:8000/devices';
const POLL_INTERVAL = 2000;

function App() {
  const [devices, setDevices] = useState([]);
  const [connected, setConnected] = useState(false);
  const [alertLog, setAlertLog] = useState([]);
  const prevCounts = useRef({});

  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch(API_URL);
        const data = await res.json();

        // Detect new alerts by comparing against what we've already logged
        data.forEach(d => {
          if (d.alert && prevCounts.current[d.ip] !== d.alert) {
            setAlertLog(prev => [
              { ip: d.ip, message: d.alert, time: new Date().toLocaleTimeString() },
              ...prev
            ].slice(0, 20));
            prevCounts.current[d.ip] = d.alert;
          }
        });

        setDevices(data);
        setConnected(true);
      } catch (err) {
        setConnected(false);
      }
    };

    poll();
    const id = setInterval(poll, POLL_INTERVAL);
    return () => clearInterval(id);
  }, []);

  const alertCount = devices.filter(d => d.alert).length;
  const gatewayCount = devices.filter(d => d.is_gateway).length;

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>ARP Monitor</h1>
          <div className="subtitle">passive network watch // {devices.length} devices tracked</div>
        </div>
        <div className="status">
          <span className={`status-dot ${connected ? '' : 'offline'}`} />
          {connected ? 'listening' : 'disconnected'}
        </div>
      </header>

      <div className="stats">
        <div className="stat-card">
          <div className="label">Devices seen</div>
          <div className="value">{devices.length}</div>
        </div>
        <div className="stat-card gateway">
          <div className="label">Gateway</div>
          <div className="value">{gatewayCount ? '1' : '—'}</div>
        </div>
        <div className="stat-card alert">
          <div className="label">Active alerts</div>
          <div className="value">{alertCount}</div>
        </div>
        <div className="stat-card">
          <div className="label">Poll interval</div>
          <div className="value">{POLL_INTERVAL / 1000}s</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">Devices</div>
        {devices.length === 0 ? (
          <div className="empty-state">no ARP traffic captured yet</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th></th>
                <th>IP Address</th>
                <th>MAC Address</th>
                <th>First seen</th>
                <th>Last seen</th>
                <th>Packets</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {devices.map(d => (
                <tr key={d.ip} className={d.alert ? 'flagged' : ''}>
                  <td><span className="pulse-dot" /></td>
                  <td>{d.ip}</td>
                  <td>{d.mac}</td>
                  <td>{d.first_seen}</td>
                  <td>{d.last_seen}</td>
                  <td>{d.count}</td>
                  <td>
                    {d.is_gateway && <span className="badge gateway">gateway</span>}
                    {d.alert && <span className="badge alert">spoofed</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {alertLog.length > 0 && (
        <div className="panel">
          <div className="panel-header">Alert log</div>
          {alertLog.map((a, i) => (
            <div className="log-entry" key={i}>
              <span className="time">{a.time}</span>
              <span>{a.ip} — {a.message}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default App;