import { useState } from 'react';
import { ago, post, when } from './util.js';

function Activity({ minutes }) {
  const now = new Date();
  const label = i => {
    const d = new Date(now.getTime() - (47 - i) * 3600e3);
    return `${d.toLocaleDateString(undefined, { weekday: 'short' })} ${d.getHours()}:00, online ${minutes[i]} min`;
  };
  const total = minutes.reduce((a, b) => a + b, 0);
  return (
    <div>
      <div className="activity" role="img" aria-label={`Online about ${Math.round(total / 60)} of the last 48 hours`}>
        {minutes.map((m, i) => <i key={i} title={label(i)} style={{ height: `${Math.max(6, m / 0.6)}%`, opacity: m ? 1 : 0.25 }} />)}
      </div>
      <div className="axis"><span>48 hours ago</span><span>now</span></div>
    </div>
  );
}

function Ports({ mac, ports, refresh }) {
  const [state, setState] = useState('');
  const check = async () => {
    setState('Checking…');
    try {
      const res = await post(`api/devices/${mac}/ports`);
      setState(res.ok ? '' : 'This device could not be checked.');
    } catch {
      setState('No connection to the monitor.');
    }
    refresh();
  };
  return (
    <div className="ports">
      {ports && (
        <>
          {ports.open.length === 0 && <p>None of the common ports are open.</p>}
          <ul>{ports.open.map(p => <li key={p.port} className={p.risky ? 'risky' : ''}><b>{p.port}</b> {p.name}{p.risky && ' (worth a look)'}</li>)}</ul>
          <small>Checked {ago(ports.time)}</small>
        </>
      )}
      <button onClick={check} disabled={state === 'Checking…'}>{state === 'Checking…' ? state : ports ? 'Check again' : 'Check open ports'}</button>
      {state !== 'Checking…' && <p role="status">{state}</p>}
    </div>
  );
}

const SOURCES = { cast: 'Google Cast', airplay: 'AirPlay', upnp: 'UPnP', mdns: 'mDNS', dhcp: 'DHCP', netbios: 'NetBIOS', dns: 'Router' };

export default function Device({ d, open, toggle, refresh }) {
  const info = d.info ?? {};
  const kind = info.kind || (d.is_gateway ? 'Router' : null);
  const title = info.name || info.vendor || kind || 'Unnamed device';
  const maker = info.maker || info.vendor;
  const about = [kind, [maker, info.model].filter(Boolean).join(' ') || info.services?.slice(0, 2).join(', ')].filter(t => t && t !== title);
  const [name, setName] = useState(null);   // null: not being edited
  const save = async e => {
    e.preventDefault();
    await post(`api/devices/${d.mac}/name`, { nickname: name });
    setName(null);
    refresh();
  };
  const facts = [
    ['Type', kind], ['Maker', info.maker || info.vendor], ['Model', info.model], ['System', info.system],
    ['MAC address', <>{d.mac}{d.private_mac && <small>Random: made up by the device for privacy, so its maker is hidden.</small>}</>],
    ['First seen', when(d.info ? info.first : d.first_seen)], ['Last seen', when(d.last_seen)], ['ARP packets', d.count.toLocaleString()],
    ['Services', info.services?.join(', ')],
    ['Names it uses', Object.entries(info.names ?? {}).map(([s, n]) => <div key={s}>{n} <small className="inline">{SOURCES[s] ?? s}</small></div>)],
    ['Other addresses', info.ips?.filter(i => i.ip !== d.ip).map(i => <div key={i.ip}>{i.ip} <small className="inline">until {when(i.last)}</small></div>)],
  ].filter(([, value]) => value && value.length !== 0);

  return (
    <li className={`device ${d.alert ? 'flagged' : ''}`}>
      <button className="summary" aria-expanded={open} onClick={toggle}>
        <span className={`dot ${info.online ? 'on' : ''}`} />
        <span className="who">
          <b>{title}</b>
          <span>{about.join(' · ') || (d.private_mac ? 'Hides its maker' : 'Nothing known yet')}</span>
        </span>
        <span className="tags">
          {d.is_gateway && <span className="badge gateway">gateway</span>}
          {d.alert && <span className="badge alert">alert</span>}
        </span>
        <span className="where"><b>{d.ip}</b><span>{info.online ? 'online' : ago(d.last_seen)}</span></span>
      </button>
      {open && (
        <div className="details">
          {info.activity && <Activity minutes={info.activity} />}
          <dl>{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
          {d.info && (name === null
            ? <div className="actions"><button onClick={() => setName(info.nickname ?? '')}>{info.nickname ? 'Change its name' : 'Name this device'}</button></div>
            : <form className="rename" onSubmit={save}>
                <input value={name} maxLength={40} autoFocus onChange={e => setName(e.target.value)} placeholder="Such as Mom's phone" aria-label="Name for this device" />
                <button>Save</button><button type="button" onClick={() => setName(null)}>Cancel</button>
              </form>)}
          {d.info && <Ports mac={d.mac} ports={info.ports} refresh={refresh} />}
        </div>
      )}
    </li>
  );
}
