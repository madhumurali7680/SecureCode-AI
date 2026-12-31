import { useState } from 'react'
import './App.css'

function App() {
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [report, setReport] = useState(null)
  const [error, setError] = useState('')
  const [patching, setPatching] = useState(false)
  const [patch, setPatch] = useState(null)
  const [patchError, setPatchError] = useState('')
  const [validation, setValidation] = useState(null)
  const [validating, setValidating] = useState(false)
  const [validationError, setValidationError] = useState('')

  async function handleScan() {
    if (!file) {
      setError('Please select a Python file.')
      return
    }

    setLoading(true)
    setError('')
    setReport(null)
    setPatch(null)
    setPatchError('')

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch('https://securecode-ai-2xx8.onrender.com/scan', {
        method: 'POST',
        body: formData
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Scan failed')
      }

      console.log('FULL SCAN RESPONSE:', data)
setReport(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  async function handleGeneratePatch(finding) {
    if (!file) return

    setPatching(true)
    setPatch(null)
    setPatchError('')

    try {
      const originalCode = await file.text()

      const response = await fetch(
        'https://securecode-ai-2xx8.onrender.com/generate-patch',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            original_code: originalCode,
            finding_id: finding.check_id,
            replacement_code: 'subprocess.run(command, shell=False)'
          })
        }
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Patch generation failed')
      }

      setPatch(data.patched_code)
    } catch (err) {
      setPatchError(err.message)
    } finally {
      setPatching(false)
    }
  }
  async function handleDownloadReport() {
  if (!report) return

  try {
    const response = await fetch(
      'https://securecode-ai-2xx8.onrender.com/generate-report',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          filename: report.filename,
          findings: report.findings || [],
          analysis: report.analysis || [],
          validation: validation
        })
      }
    )

    const data = await response.json()

    if (!response.ok) {
      throw new Error(data.detail || 'Report generation failed')
    }

    const blob = new Blob(
      [JSON.stringify(data, null, 2)],
      { type: 'application/json' }
    )

    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = url
    link.download = 'SecureCode_Security_Report.json'

    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)

    URL.revokeObjectURL(url)

  } catch (err) {
    setError(err.message)
  }
}

  function handleDownloadPatch() {
    if (!patch || !file) return

    const blob = new Blob([patch], {
      type: 'text/x-python'
    })

    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = url
    link.download = `${file.name.replace(/\.py$/i, '')}.patched.py`

    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)

    URL.revokeObjectURL(url)
  }
   async function handleValidatePatch() {
  if (!patch) {
    setValidationError('Generate a patch first.')
    return
  }

  setValidating(true)
  setValidation(null)
  setValidationError('')

  try {
    const response = await fetch(
      'https://securecode-ai-2xx8.onrender.com/validate-patch',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          patched_code: patch
        })
      }
    )

    const data = await response.json()
    console.log("Agent 2 Analysis:", data.analysis)
    console.log("Scanner Findings:", data.findings)

    if (!response.ok) {
      throw new Error(data.detail || 'Patch validation failed')
    }

    setValidation(data)
  } catch (err) {
    setValidationError(err.message)
  } finally {
    setValidating(false)
  }
}
  const findings = report?.findings || []

  const severityCounts = {
    ERROR: findings.filter(f => f.extra?.severity === 'ERROR').length,
    WARNING: findings.filter(f => f.extra?.severity === 'WARNING').length,
    INFO: findings.filter(f => f.extra?.severity === 'INFO').length
  }

  return (
    <div className="app">
      <nav className="navbar">
        <h2>🛡️ SecureCode AI</h2>
        <span>Security Dashboard</span>
      </nav>

      <main className="dashboard">
        <section className="welcome">
          <p className="tag">AI-POWERED CODE SECURITY</p>
          <h1>Code Vulnerability Dashboard</h1>
          <p>Scan your Python code and discover potential security risks.</p>
        </section>

        <section className="upload-box">
          <h2>Start Security Audit</h2>
          <p>Select a Python file to scan.</p>

          <input
            type="file"
            accept=".py"
            onChange={e => {
              setFile(e.target.files[0])
              setReport(null)
              setPatch(null)
              setError('')
              setPatchError('')
            }}
          />

          {file && <p>Selected file: {file.name}</p>}

          <button onClick={handleScan} disabled={loading}>
            {loading ? 'Scanning...' : 'Start Security Scan'}
          </button>

          {error && <p className="error">{error}</p>}
        </section>

        {report && (
          <section className="dashboard-results">
            <h2>Security Overview</h2>

            <div className="stats">
              <div className="stat-card">
                <span>Total Findings</span>
                <strong>{report.total_findings}</strong>
              </div>

              <div className="stat-card">
                <span>Error</span>
                <strong>{severityCounts.ERROR}</strong>
              </div>

              <div className="stat-card">
                <span>Warning</span>
                <strong>{severityCounts.WARNING}</strong>
              </div>

              <div className="stat-card">
                <span>Info</span>
                <strong>{severityCounts.INFO}</strong>
              </div>
            </div>

            <h2>Scan Details</h2>
            <p>File: {report.filename}</p>
            <p>Total findings: {report.total_findings}</p>
            <button onClick={handleDownloadReport}>
  Download Security Report
</button>

            {findings.length === 0 ? (
              <p>No findings reported by Semgrep.</p>
            ) : (
              findings.map((finding, index) => (
                <article className="finding" key={index}>
                  <h3>{finding.check_id}</h3>

                  <p>{finding.extra?.message}</p>

                  <p>
                    Severity: {finding.extra?.severity || 'Unknown'}
                  </p>

                  <p>
                    Line: {finding.start?.line || 'Unknown'}
                  </p>

                  <p>File: {report.filename}</p>

                  <h4>Agent 2 - Vulnerability Analysis</h4>

{(report.analysis || [])
  .filter(item => item.check_id === finding.check_id)
  .map((item, analysisIndex) => (
    <div key={analysisIndex}>
      <p>
        <strong>Risk Level:</strong> {item.risk_level}
      </p>

      <p>
        <strong>Severity:</strong> {item.severity}
      </p>

      <p>
        <strong>Description:</strong> {item.description}
      </p>

      <p>
        <strong>Security Impact:</strong> {item.security_impact}
      </p>

      <p>
        <strong>Recommendation:</strong> {item.recommendation}
      </p>
    </div>
  ))}

                  <button
                    onClick={() => handleGeneratePatch(finding)}
                    disabled={patching}
                  >
                    {patching ? 'Generating...' : 'Generate Patch'}
                  </button>
                </article>
              ))
            )}

            {patchError && (
              <p className="error">{patchError}</p>
            )}

            {patch !== null && (
              <section className="patch-section">
                <h2>Suggested Patch Preview</h2>

                <p>
                  This is a draft change. Review and test it before
                  using it in your project.
                </p>

                <pre className="patch-preview">
                  <code>{patch}</code>
                </pre>

                <button onClick={handleDownloadPatch}>
                  Download Patched File
                </button>
                <button
  onClick={handleValidatePatch}
  disabled={validating}
>
  {validating ? 'Validating...' : 'Validate Patch'}
</button>

{validationError && (
  <p className="error">{validationError}</p>
)}

{validation && (
  <div className="validation-result">
    <h3>Agent 4 - Patch Validation</h3>

    <p>
      Status: <strong>{validation.status}</strong>
    </p>

    <p>{validation.message}</p>

    <p>
      Remaining vulnerabilities: {validation.remaining_vulnerabilities}
    </p>

    <p>
      Total findings: {validation.total_findings}
    </p>
  </div>
)}

                <p className="disclaimer">
                  This basic demonstration does not verify that the
                  generated patch is secure or correct.
                </p>
              </section>
            )}

            <p className="disclaimer">
              Automated findings require human review.
              A clean scan does not guarantee secure code.
            </p>
          </section>
        )}
      </main>

      <footer>SecureCode AI — Intelligent Code Security</footer>
    </div>
  )
}

export default App