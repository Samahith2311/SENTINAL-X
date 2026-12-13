// Deterministic SVG Attack Graph per SPEC §16
import React, { useState, useEffect, useRef } from "react";
import { ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export default function AttackGraph() {
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);

  // SVG Pan & Zoom state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });

  const fetchGraph = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/graph");
      if (!res.ok) throw new Error("Failed to load attack graph");
      const data = await res.json();
      setGraphData(data);
    } catch (err) {
      setError(err.message || "Failed to load attack graph");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchGraph();
  }, []);

  // Compute node coordinates deterministically in 4 columns
  // Column 0: Source IPs (x = 100)
  // Column 1: Services / APIs (x = 350)
  // Column 2: Incidents (x = 650)
  // Column 3: Assets (x = 950)
  const COL_X = [120, 360, 640, 920];
  const ROW_HEIGHT = 80;

  const nodesByCol = [[], [], [], []];
  (graphData.nodes || []).forEach((n) => {
    const colIdx = Math.max(0, Math.min(3, n.column ?? 0));
    nodesByCol[colIdx].push(n);
  });

  const nodePositions = {};
  nodesByCol.forEach((colNodes, colIdx) => {
    colNodes.forEach((node, rowIdx) => {
      nodePositions[node.id] = {
        x: COL_X[colIdx],
        y: 100 + rowIdx * ROW_HEIGHT,
        node,
      };
    });
  });

  const handleMouseDown = (e) => {
    setIsDragging(true);
    setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const handleMouseMove = (e) => {
    if (!isDragging) return;
    setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
  };

  const handleMouseUp = () => {
    setIsDragging(false);
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-3">
        <div>
          <h1 className="text-lg font-medium text-text">Attack graph</h1>
          <p className="text-xs text-muted mt-1">
            Deterministic relationships derived strictly from database events, incidents and assets
          </p>
        </div>

        {/* Controls */}
        <div className="flex items-center gap-2">
          <div className="flex items-center bg-surface border border-border rounded p-0.5">
            <button
              onClick={() => setZoom((z) => Math.min(2, z + 0.15))}
              className="h-8 w-8 inline-flex items-center justify-center text-muted hover:text-text hover:bg-raised rounded transition-colors"
              title="Zoom in"
            >
              <ZoomIn className="w-4 h-4" />
            </button>
            <button
              onClick={() => setZoom((z) => Math.max(0.5, z - 0.15))}
              className="h-8 w-8 inline-flex items-center justify-center text-muted hover:text-text hover:bg-raised rounded transition-colors"
              title="Zoom out"
            >
              <ZoomOut className="w-4 h-4" />
            </button>
            <button
              onClick={resetView}
              className="h-8 w-8 inline-flex items-center justify-center text-muted hover:text-text hover:bg-raised rounded transition-colors"
              title="Reset view"
            >
              <RotateCcw className="w-4 h-4" />
            </button>
          </div>

          <button
            onClick={fetchGraph}
            disabled={loading}
            className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors"
          >
            {loading ? "Refreshing" : "Refresh"}
          </button>
        </div>
      </div>

      {/* Main Canvas + Detail Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 h-[600px]">
        {/* SVG Viewport */}
        <div
          className="lg:col-span-3 bg-surface border border-border rounded-lg relative overflow-hidden select-none cursor-grab active:cursor-grabbing flex flex-col justify-between"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
        >
          {/* Column Headers */}
          <div className="absolute top-0 left-0 right-0 h-9 bg-surface border-b border-border grid grid-cols-4 text-center text-[11px] font-medium text-muted items-center z-10 pointer-events-none">
            <div>1. Threat sources</div>
            <div>2. Decoy endpoints</div>
            <div>3. Correlation incidents</div>
            <div>4. Protected assets</div>
          </div>

          {loading ? (
            <div className="flex items-center justify-center h-full text-xs text-muted font-mono">
              Generating attack graph
            </div>
          ) : error ? (
            <div className="p-6 text-center text-xs text-critical">{error}</div>
          ) : graphData.nodes.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-xs text-muted">
              <span>No recorded graph entities. Trigger scenario traffic to visualize relationships.</span>
            </div>
          ) : (
            <svg
              className="w-full h-full"
              viewBox="0 0 1100 600"
              style={{
                transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                transformOrigin: "center center",
                transition: isDragging ? "none" : "transform 0.1s ease-out",
              }}
            >
              {/* Grid Guide Lines */}
              {COL_X.map((x, i) => (
                <line
                  key={i}
                  x1={x}
                  y1={40}
                  x2={x}
                  y2={580}
                  stroke="var(--border)"
                  strokeDasharray="4 4"
                  opacity={0.4}
                />
              ))}

              {/* Render Edges */}
              {(graphData.edges || []).map((edge) => {
                const src = nodePositions[edge.source];
                const dst = nodePositions[edge.target];
                if (!src || !dst) return null;

                const dx = dst.x - src.x;
                const pathD = `M ${src.x} ${src.y} C ${src.x + dx / 2} ${src.y}, ${src.x + dx / 2} ${dst.y}, ${dst.x} ${dst.y}`;

                return (
                  <g key={edge.id} className="group">
                    <path
                      d={pathD}
                      fill="none"
                      stroke={edge.type === "triggered" ? "var(--critical)" : "var(--accent)"}
                      strokeWidth={edge.type === "triggered" ? 2.5 : 1.5}
                      strokeOpacity={0.6}
                      className="group-hover:stroke-opacity-100 transition-opacity"
                    />
                    <text
                      x={(src.x + dst.x) / 2}
                      y={(src.y + dst.y) / 2 - 4}
                      fill="var(--muted)"
                      fontSize="11"
                      fontFamily="IBM Plex Mono"
                      textAnchor="middle"
                    >
                      {edge.label}
                    </text>
                  </g>
                );
              })}

              {/* Render Nodes */}
              {Object.entries(nodePositions).map(([nodeId, pos]) => {
                const node = pos.node;
                const isSelected = selectedNode?.id === node.id;

                let strokeColor = "var(--border)";
                let fillColor = "var(--raised)";
                let fillOpacity = 1;
                if (node.type === "incident") {
                  strokeColor = "var(--critical)";
                  fillColor = "var(--critical)";
                  fillOpacity = 0.12;
                } else if (node.type === "source") {
                  strokeColor = "var(--accent)";
                  fillColor = "var(--accent)";
                  fillOpacity = 0.12;
                } else if (node.type === "asset") {
                  strokeColor = "var(--text)";
                }

                return (
                  <g
                    key={nodeId}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedNode(node);
                    }}
                    className="cursor-pointer group"
                  >
                    <rect
                      x={-75}
                      y={-22}
                      width={150}
                      height={44}
                      rx={6}
                      fill={fillColor}
                      fillOpacity={fillOpacity}
                      stroke={isSelected ? "var(--accent)" : strokeColor}
                      strokeWidth={isSelected ? 2.5 : 1.2}
                      className="transition-opacity group-hover:brightness-125"
                    />
                    <text
                      x={0}
                      y={-3}
                      fill="var(--text)"
                      fontSize="11"
                      fontWeight="500"
                      fontFamily="IBM Plex Sans"
                      textAnchor="middle"
                    >
                      {node.label.length > 20 ? node.label.slice(0, 18) + "…" : node.label}
                    </text>
                    <text
                      x={0}
                      y={12}
                      fill="var(--muted)"
                      fontSize="11"
                      fontFamily="IBM Plex Mono"
                      textAnchor="middle"
                    >
                      {node.type}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          <div className="p-2 border-t border-border text-xs text-muted flex items-center justify-between bg-surface z-10">
            <span>Nodes: {graphData.total_nodes || 0} &bull; Edges: {graphData.total_edges || 0}</span>
            <span>Click a node to inspect its records</span>
          </div>
        </div>

        {/* Node Inspector Panel */}
        <div className="bg-surface border border-border rounded-lg p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-medium text-text border-b border-border pb-3 mb-4">Node inspector</h2>

            {selectedNode ? (
              <div className="space-y-3 text-xs">
                <div>
                  <div className="text-xs text-muted">Node ID</div>
                  <div className="font-mono text-accent">{selectedNode.id}</div>
                </div>

                <div>
                  <div className="text-xs text-muted">Entity type</div>
                  <div className="font-mono text-text">{selectedNode.type}</div>
                </div>

                <div>
                  <div className="text-xs text-muted">Label</div>
                  <div className="text-text">{selectedNode.label}</div>
                </div>

                <div>
                  <div className="text-xs text-muted mb-1">
                    Constituent record IDs
                  </div>
                  <div className="flex flex-wrap gap-1 font-mono text-xs">
                    {(selectedNode.record_ids || []).map((rid) => (
                      <span key={rid} className="text-muted">
                        {rid}
                      </span>
                    ))}
                  </div>
                </div>

                {selectedNode.metadata && Object.keys(selectedNode.metadata).length > 0 && (
                  <div>
                    <div className="text-xs text-muted mb-1">
                      Entity attributes
                    </div>
                    <pre className="bg-raised p-2 rounded font-mono text-xs text-muted overflow-x-auto">
                      {JSON.stringify(selectedNode.metadata, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs text-muted py-10 text-center">
                Select a node in the graph to inspect its source database relationships.
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-border text-xs text-muted">
            Strict empirical derivation per SPEC §16
          </div>
        </div>
      </div>
    </div>
  );
}
