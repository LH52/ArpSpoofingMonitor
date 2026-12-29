import { useState, useEffect, useCallback } from 'react';
import Device from './Device.jsx';
import { post, savedPin, when } from './util.js';
import './App.css';

const POLL_INTERVAL = 2000;

const byAddress = ip => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);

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
  const [open, setOpen] = useState(null);   // the IP address whose details show
  const [filter, setFilter] = useState('all');
  const [connected, setConnected] = useState(false);
  const [locked, setLocked] = useState(null);   // null, or why the PIN form shows

  const poll = useCallback(async () => {
    try {
      const res = await fetch('api/status', { headers: { 'X-Pin': savedPin() } });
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

  const devices = [...(data?.devices ?? [])].sort((a, b) =>
    b.is_gateway - a.is_gateway || (b.info?.online ?? false) - (a.info?.online ?? false) || byAddress(a.ip) - byAddress(b.ip));
  const online = devices.filter(d => d.info?.online).length;
  const dayAgo = (data?.now ?? 0) - 86400;
  const isNew = d => d.info && d.info.first > dayAgo;
  const shown = devices.filter(d => filter === 'all' || (filter === 'online' ? d.info?.online : filter === 'new' ? isNew(d) : !d.info?.online));
  const signal = data?.signal;
  const alerts = data?.alerts ?? [];
  const active = alerts.filter(a => a.active);
  const listening = connected && data?.listening;

  const dismiss = async a => { await post(`api/alerts/${a.id}/dismiss`); poll(); };
  const trust = async a => {
    if (!confirm(`Only do this if you replaced your router.\n\nTrust ${a.mac} as the router from now on?`)) return;
    await post('api/gateway', { mac: a.mac });
    poll();
  };

  if (asking) return <PinForm problem={locked} onDone={poll} />;

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>ARP Monitor</h1>
          <div className="subtitle">network watch // {data?.iface ?? 'no interface'}</div>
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
          <div className="label">Online now</div>
          <div className="value">{online}<small> of {devices.length}</small></div>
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

      {data?.subnet && (
        <p className="network">
          Network {data.subnet} · this computer is {data.own_ip}
          {signal != null && ` · Wi-Fi signal ${signal >= -55 ? 'strong' : signal >= -68 ? 'good' : signal >= -78 ? 'weak' : 'very weak'} (${signal} dBm)`}
        </p>
      )}

      <div className="panel">
        <div className="panel-header with-filter">
          <span>Devices</span>
          <div className="filter" role="group" aria-label="Show">
            {[['all', 'All'], ['online', 'Online'], ['offline', 'Offline'], ['new', 'New today']].map(([id, label]) => (
              <button key={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>{label}</button>
            ))}
          </div>
        </div>
        {shown.length === 0
          ? <div className="empty-state">{devices.length ? 'no devices here' : 'no devices found yet'}</div>
          : <ul className="devices">{shown.map(d => <Device key={d.ip} d={d} open={open === d.ip} toggle={() => setOpen(open === d.ip ? null : d.ip)} refresh={poll} />)}</ul>}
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

      {data?.events?.length > 0 && (
        <div className="panel">
          <div className="panel-header">What happened</div>
          <div className="events">
            {data.events.map((e, i) => (
              <div className={`log-entry event ${e.kind}`} key={`${e.time}-${i}`}>
                <span className="time">{when(e.time)}</span>
                <span><b>{e.name || e.mac}</b> {e.text}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
