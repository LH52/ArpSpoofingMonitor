import { useState, useEffect, useCallback } from 'react';
import './App.css';

const POLL_INTERVAL = 2000;

const pad = n => String(n).padStart(2, '0');
function when(seconds) {
  const d = new Date(seconds * 1000);
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return d.toDateString() === new Date().toDateString()
    ? time
    : `${d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })} ${time.slice(0, 5)}`;
}
const byAddress = ip => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);

const savedPin = () => localStorage.getItem('pin') ?? '';
const post = (path, body) => fetch(path, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-ARP-Monitor': '1', 'X-Pin': savedPin() },
  body: body && JSON.stringify(body),
});

function PinForm({ problem, onDone }) {
  const [pin, setPin] = useState('');
  return (
    <form className="pin" onSubmit={e => { e.preventDefault(); localStorage.setItem('pin', pin.trim()); setPin(''); onDone(); }}>
      <h1>ARP Monitor</h1>
      <label>PIN<input type="password" inputMode="numeric" autoComplete="current-password" autoFocus value={pin} onChange={e => setPin(e.target.value)} /></label>
      <p role="alert">{problem}</p>
      <button disabled={!pin.trim()}>Open</button>
    </form>
  );
}

function App() {
  const [data, setData] = useState(null);
  const [connected, setConnected] = useState(false);
  const [locked, setLocked] = useState(null);   // null, or why the PIN form shows

  const poll = useCallback(async () => {
    try {
      const res = await fetch('/api/status', { headers: { 'X-Pin': savedPin() } });
      if (res.status === 401 || res.status === 429) {
        setLocked(res.status === 429 ? 'Too many wrong tries. Wait 5 minutes.' : savedPin() ? 'Wrong PIN.' : '');
        localStorage.removeItem('pin');
        return;
      }
      if (!res.ok) throw new Error(res.status);
      setData(await res.json());
      setConnected(true);
      setLocked(null);
    } catch {
      setConnected(false);
    }
  }, []);

  const asking = locked !== null;
  useEffect(() => {
    if (asking) return;
    const first = setTimeout(poll, 0);
    const id = setInterval(poll, POLL_INTERVAL);
    return () => { clearTimeout(first); clearInterval(id); };
  }, [poll, asking]);

  const devices = [...(data?.devices ?? [])].sort((a, b) => b.is_gateway - a.is_gateway || byAddress(a.ip) - byAddress(b.ip));
  const alerts = data?.alerts ?? [];
  const active = alerts.filter(a => a.active);
  const listening = connected && data?.listening;

  const dismiss = async a => { await post(`/api/alerts/${a.id}/dismiss`); poll(); };
  const trust = async a => {
    if (!confirm(`Only do this if you replaced your router.\n\nTrust ${a.mac} as the router from now on?`)) return;
    await post('/api/gateway', { mac: a.mac });
    poll();
  };

  if (asking) return <PinForm problem={locked} onDone={poll} />;

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>ARP Monitor</h1>
          <div className="subtitle">passive network watch // {data?.iface ?? 'no interface'}</div>
        </div>
        <div className="status" role="status">
          <span className={`status-dot ${listening ? '' : 'offline'}`} />
          {!connected ? 'disconnected' : listening ? 'listening' : data?.error || 'starting'}
        </div>
      </header>

      {active.map(a => (
        <section className={`alarm ${a.severity}`} key={a.id} role="alert">
          <div>
            <b>{a.severity === 'critical' ? 'Possible ARP spoofing' : 'Unusual ARP traffic'}{a.ip && ` on ${a.ip}`}</b>
            <p>{a.message}{a.expected && ` Expected ${a.expected}.`}</p>
          </div>
          <div className="actions">
            {a.kind === 'gateway' && <button onClick={() => trust(a)}>I replaced my router</button>}
            <button onClick={() => dismiss(a)}>Dismiss</button>
          </div>
        </section>
      ))}

      <div className="stats">
        <div className="stat-card">
          <div className="label">Devices seen</div>
          <div className="value">{devices.length}</div>
        </div>
        <div className="stat-card gateway">
          <div className="label">Gateway</div>
          <div className="value small">{data?.gateway_ip ?? '—'}</div>
          <div className="detail">{data?.gateway_mac ?? 'not seen yet'}</div>
        </div>
        <div className={`stat-card ${active.length ? 'alert' : ''}`}>
          <div className="label">Active alerts</div>
          <div className="value">{active.length}</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">Devices</div>
        {devices.length === 0 ? (
          <div className="empty-state">no ARP traffic captured yet</div>
        ) : (
          <table>
            <thead>
              <tr><th>IP Address</th><th>Name</th><th>MAC Address</th><th>First seen</th><th>Last seen</th><th>Packets</th></tr>
            </thead>
            <tbody>
              {devices.map(d => (
                <tr key={d.ip} className={d.alert ? 'flagged' : ''}>
                  <td data-label="IP address">
                    {d.ip}
                    {d.is_gateway && <span className="badge gateway">gateway</span>}
                    {d.alert && <span className="badge alert">alert</span>}
                  </td>
                  <td data-label="Name">{d.hostname ?? '…'}</td>
                  <td data-label="MAC address">
                    {d.mac}
                    {d.private_mac && <span className="badge private" title="Made up by the device for privacy. Phones do this.">random</span>}
                  </td>
                  <td data-label="First seen">{when(d.first_seen)}</td>
                  <td data-label="Last seen">{when(d.last_seen)}</td>
                  <td data-label="Packets">{d.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {alerts.length > 0 && (
        <div className="panel">
          <div className="panel-header">Alert log</div>
          {alerts.map(a => (
            <div className={`log-entry ${a.severity} ${a.active ? '' : 'past'}`} key={a.id}>
              <span className="time">{when(a.first)}</span>
              <span>{a.ip && `${a.ip}: `}{a.message}{a.times > 1 && ` Seen ${a.times} times.`}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default App;
