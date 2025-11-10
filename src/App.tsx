import { useState } from 'react'
import { open } from '@tauri-apps/plugin-dialog'
import { invoke } from '@tauri-apps/api/core'
import './App.css'

interface SectionInfo {
  name: string
  virtual_size: number
  virtual_address: number
  size_of_raw_data: number
  characteristics: string[]
}

interface PEAnalysis {
  is_valid_pe: boolean
  magic: string
  architecture: string
  sections: SectionInfo[]
  imports: string[]
  exports: string[]
  entry_point: number
  image_base: number
  subsystem: string
  characteristics: string[]
  dll_characteristics: string[]
  number_of_sections: number
  timestamp: number
}

export default function App() {
  const [analysis, setAnalysis] = useState<PEAnalysis | null>(null)
  const [fileName, setFileName] = useState<string>('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string>('')
  const [activeTab, setActiveTab] = useState<'overview' | 'sections' | 'imports' | 'exports'>('overview')

  async function handleFileSelect() {
    try {
      setError('')
      setLoading(true)

      const selected = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'PE Files', extensions: ['exe', 'dll', 'sys', 'ocx', 'scr'] },
        ],
      })

      if (typeof selected === 'string') {
        setFileName(selected.split(/[\\/]/).pop() || selected)

        const result = await invoke<PEAnalysis>('analyze_pe_file', {
          filePath: selected,
        })

        setAnalysis(result)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
      setAnalysis(null)
    } finally {
      setLoading(false)
    }
  }

  const formatTimestamp = (timestamp: number) => {
    const date = new Date(timestamp * 1000)
    return date.toLocaleString()
  }

  return (
    <div className="app">
      <div className="header">
        <h1>🔍 PE File Analyzer</h1>
        <p>Analyze Win32 and Win64 PE executables</p>
      </div>

      <div className="container">
        <button onClick={handleFileSelect} className="select-btn" disabled={loading}>
          {loading ? 'Analyzing...' : '📂 Select PE File'}
        </button>

        {error && (
          <div className="error">
            <strong>❌ Error:</strong> {error}
          </div>
        )}

        {fileName && !error && (
          <div className="filename">
            <strong>File:</strong> {fileName}
          </div>
        )}

        {analysis && (
          <div className="analysis">
            <div className="tabs">
              <button
                className={activeTab === 'overview' ? 'tab active' : 'tab'}
                onClick={() => setActiveTab('overview')}
              >
                Overview
              </button>
              <button
                className={activeTab === 'sections' ? 'tab active' : 'tab'}
                onClick={() => setActiveTab('sections')}
              >
                Sections ({analysis.number_of_sections})
              </button>
              <button
                className={activeTab === 'imports' ? 'tab active' : 'tab'}
                onClick={() => setActiveTab('imports')}
              >
                Imports ({analysis.imports.length})
              </button>
              <button
                className={activeTab === 'exports' ? 'tab active' : 'tab'}
                onClick={() => setActiveTab('exports')}
              >
                Exports ({analysis.exports.length})
              </button>
            </div>

            <div className="tab-content">
              {activeTab === 'overview' && (
                <div className="overview">
                  <div className="info-grid">
                    <div className="info-card">
                      <div className="info-label">Magic Number</div>
                      <div className="info-value magic">{analysis.magic}</div>
                    </div>
                    <div className="info-card">
                      <div className="info-label">Architecture</div>
                      <div className="info-value">{analysis.architecture}</div>
                    </div>
                    <div className="info-card">
                      <div className="info-label">Subsystem</div>
                      <div className="info-value">{analysis.subsystem}</div>
                    </div>
                    <div className="info-card">
                      <div className="info-label">Entry Point</div>
                      <div className="info-value">0x{analysis.entry_point.toString(16).toUpperCase()}</div>
                    </div>
                    <div className="info-card">
                      <div className="info-label">Image Base</div>
                      <div className="info-value">0x{analysis.image_base.toString(16).toUpperCase()}</div>
                    </div>
                    <div className="info-card">
                      <div className="info-label">Timestamp</div>
                      <div className="info-value small">{formatTimestamp(analysis.timestamp)}</div>
                    </div>
                  </div>

                  <div className="characteristics-section">
                    <h3>File Characteristics</h3>
                    <div className="tags">
                      {analysis.characteristics.map((char, idx) => (
                        <span key={idx} className="tag">{char}</span>
                      ))}
                    </div>
                  </div>

                  {analysis.dll_characteristics.length > 0 && (
                    <div className="characteristics-section">
                      <h3>DLL Characteristics</h3>
                      <div className="tags">
                        {analysis.dll_characteristics.map((char, idx) => (
                          <span key={idx} className="tag tag-dll">{char}</span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'sections' && (
                <div className="sections">
                  {analysis.sections.map((section, idx) => (
                    <div key={idx} className="section-card">
                      <div className="section-header">
                        <h3>{section.name || `Section ${idx + 1}`}</h3>
                      </div>
                      <div className="section-details">
                        <div className="detail">
                          <span className="label">Virtual Address:</span>
                          <span className="value">0x{section.virtual_address.toString(16).toUpperCase()}</span>
                        </div>
                        <div className="detail">
                          <span className="label">Virtual Size:</span>
                          <span className="value">{section.virtual_size} bytes</span>
                        </div>
                        <div className="detail">
                          <span className="label">Raw Data Size:</span>
                          <span className="value">{section.size_of_raw_data} bytes</span>
                        </div>
                      </div>
                      {section.characteristics.length > 0 && (
                        <div className="section-characteristics">
                          {section.characteristics.map((char, charIdx) => (
                            <span key={charIdx} className="tag tag-section">{char}</span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {activeTab === 'imports' && (
                <div className="list-view">
                  {analysis.imports.length > 0 ? (
                    <ul>
                      {analysis.imports.map((imp, idx) => (
                        <li key={idx}>{imp}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="empty">No imports found</p>
                  )}
                </div>
              )}

              {activeTab === 'exports' && (
                <div className="list-view">
                  {analysis.exports.length > 0 ? (
                    <ul>
                      {analysis.exports.map((exp, idx) => (
                        <li key={idx}>{exp}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="empty">No exports found</p>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
