import { useEffect, useMemo } from "react";
import { CircleMarker, GeoJSON, MapContainer, Tooltip, useMap } from "react-leaflet";
import { feature } from "topojson-client";
import world from "world-atlas/countries-50m.json";
import { countryName, numericToAlpha2 } from "../api";
import { Empty, Panel } from "./ui";

// Country shapes and a centroid per ISO alpha-2 code, computed once from the bundled atlas,
// so the map needs no external tile server.
const GEO = feature(world, world.objects.countries);
// Shapes that cross the date line (Fiji, Russia, …) would draw a line across the whole map;
// shift their western-hemisphere points east by 360 degrees so each ring stays continuous.
for (const f of GEO.features) {
  const polys = f.geometry.type === "MultiPolygon" ? f.geometry.coordinates : f.geometry.type === "Polygon" ? [f.geometry.coordinates] : [];
  for (const poly of polys)
    for (const ring of poly) {
      const lons = ring.map((pt) => pt[0]);
      if (Math.max(...lons) - Math.min(...lons) > 180) for (const pt of ring) if (pt[0] < 0) pt[0] += 360;
    }
}
const CENTROIDS = {};
const SHAPES = {};
const AREA = {};
for (const f of GEO.features) {
  const a2 = numericToAlpha2(f.id) || (f.properties.name === "Kosovo" ? "XK" : null);
  if (!a2) continue;
  // Planar centroid of the largest outer ring, so islands and overseas territories
  // don't pull the marker into the sea.
  const rings = f.geometry.type === "MultiPolygon" ? f.geometry.coordinates.map((p) => p[0]) : [f.geometry.coordinates[0]];
  let best = null;
  for (const ring of rings) {
    let a = 0, cx = 0, cy = 0;
    for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
      const [x0, y0] = ring[j], [x1, y1] = ring[i];
      const k = x0 * y1 - x1 * y0;
      a += k; cx += (x0 + x1) * k; cy += (y0 + y1) * k;
    }
    if (a && (!best || Math.abs(a) > Math.abs(best.a))) best = { a, lon: cx / (3 * a), lat: cy / (3 * a) };
  }
  // Some territories share their country's code (e.g. Ashmore and Cartier Is. = AU); keep the largest shape.
  if (best && Math.abs(best.a) > (AREA[a2] || 0)) {
    AREA[a2] = Math.abs(best.a);
    SHAPES[a2] = f;
    CENTROIDS[a2] = [best.lat, best.lon];
  }
}
CENTROIDS.US = [39.5, -98.35]; // contiguous US, not Alaska-weighted

const FOCUS_BOUNDS = {
  AU: [[-44, 112], [-10, 154]],
  GB: [[49.8, -8.7], [59.5, 2.1]],
};

function Fit({ focus }) {
  const map = useMap();
  useEffect(() => {
    if (FOCUS_BOUNDS[focus]) map.flyToBounds(FOCUS_BOUNDS[focus], { duration: 0.8 });
    else if (focus && SHAPES[focus]) map.flyTo(CENTROIDS[focus], 4, { duration: 0.8 });
    else map.flyTo([25, 10], 1.6, { duration: 0.8 });
  }, [focus]);
  return null;
}

export default function WorldMap({ data, focus, onCountry, windowLabel }) {
  const max = Math.max(1, ...(data || []).map((d) => d.count));
  const radius = (n) => 4 + 26 * Math.sqrt(n / max);
  const unplaced = (data || []).filter((d) => !CENTROIDS[d.country]).reduce((s, d) => s + d.count, 0);
  const hit = useMemo(() => new Set((data || []).map((d) => d.country)), [data]);

  return (
    <Panel
      title={`Victims by country · ${windowLabel}`}
      right={
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1"><i className="inline-block h-2.5 w-2.5 rounded-full border border-dashed border-amber-300 bg-amber-400/40" /> claimed</span>
          <span className="flex items-center gap-1"><i className="inline-block h-2.5 w-2.5 rounded-full bg-rose-500" /> confirmed</span>
          {focus && <button className="btn" onClick={() => onCountry("")}>World view</button>}
        </div>
      }
      bodyClass="relative"
      className="h-[440px]"
    >
      <MapContainer center={[25, 10]} zoom={1.6} zoomSnap={0.2} minZoom={1} worldCopyJump
        attributionControl={false} className="h-full w-full rounded-b-xl">
        <GeoJSON
          data={GEO}
          style={(f) => {
            const a2 = numericToAlpha2(f.id);
            const active = a2 && a2 === focus;
            return {
              color: active ? "#22d3ee" : "#1e293b",
              weight: active ? 1.4 : 0.6,
              fillColor: hit.has(a2) ? "#1e293b" : "#0f172a",
              fillOpacity: 1,
            };
          }}
        />
        {(data || []).filter((d) => CENTROIDS[d.country]).map((d) => (
          <CircleMarker
            key={d.country}
            center={CENTROIDS[d.country]}
            radius={radius(d.count)}
            pathOptions={{ color: "#fbbf24", weight: 1.2, dashArray: "3 2", fillColor: "#f59e0b", fillOpacity: 0.35 }}
            eventHandlers={{ click: () => onCountry(d.country === focus ? "" : d.country) }}
          >
            <Tooltip direction="top" offset={[0, -4]}>
              <b>{countryName(d.country)}</b>: {d.count} listed
              <br />
              <span style={{ color: "#fbbf24" }}>{d.claimed} claimed</span>
              {d.confirmed > 0 && <span style={{ color: "#fb7185" }}> · {d.confirmed} confirmed</span>}
            </Tooltip>
          </CircleMarker>
        ))}
        {(data || []).filter((d) => CENTROIDS[d.country] && d.confirmed > 0).map((d) => (
          <CircleMarker key={d.country + "c"} center={CENTROIDS[d.country]} radius={radius(d.confirmed) * 0.9}
            interactive={false} pathOptions={{ stroke: false, fillColor: "#f43f5e", fillOpacity: 0.85 }} />
        ))}
        <Fit focus={focus} />
      </MapContainer>
      {data && data.length === 0 && <div className="absolute inset-0 grid place-items-center"><Empty /></div>}
      {unplaced > 0 && (
        <div className="absolute bottom-2 left-3 text-[10.5px] text-slate-500">{unplaced} listings with no mappable country</div>
      )}
    </Panel>
  );
}
