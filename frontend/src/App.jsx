import React from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import Home from './pages/Home';
import Report from './pages/Report';
import History from './pages/History';

function App() {
  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <div className="w-full max-w-6xl mx-auto py-8">
        <Router>
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/report" element={<Report />} />
            <Route path="/history" element={<History />} />
          </Routes>
        </Router>
      </div>
    </div>
  );
}

export default App;
