import { Routes, Route } from 'react-router-dom'
import { Layout } from './components/layout/Layout'
import { Dashboard }       from './pages/Dashboard'
import { BinaryAnalysis }  from './pages/BinaryAnalysis'
import { CPGViewer }       from './pages/CPGViewer'
import { SemanticLifting } from './pages/SemanticLifting'
import { SSCKGExplorer }   from './pages/SSCKGExplorer'
import { RiskAnalysis }    from './pages/RiskAnalysis'
import { APTDetection }    from './pages/APTDetection'
import { TestPlatform }    from './pages/TestPlatform'

function Settings() {
  return (
    <div className="p-6">
      <h2 className="text-lg font-semibold text-slate-100">Settings</h2>
      <p className="text-slate-400 text-sm mt-2">Configuration options for the SCAA pipeline.</p>
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/"         element={<Dashboard />}       />
        <Route path="/analyse"  element={<BinaryAnalysis />}  />
        <Route path="/cpg"      element={<CPGViewer />}       />
        <Route path="/semantic" element={<SemanticLifting />} />
        <Route path="/ssckg"    element={<SSCKGExplorer />}   />
        <Route path="/risk"     element={<RiskAnalysis />}    />
        <Route path="/apt"      element={<APTDetection />}    />
        <Route path="/testbed"  element={<TestPlatform />}    />
        <Route path="/settings" element={<Settings />}        />
      </Route>
    </Routes>
  )
}
